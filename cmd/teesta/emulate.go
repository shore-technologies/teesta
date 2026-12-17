package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/ciutil"
	"github.com/shore-technologies/teesta/internal/emulate"
	"github.com/shore-technologies/teesta/internal/launch"
	"github.com/shore-technologies/teesta/internal/ui"
)

// kvmStatus reports whether KVM is usable. Tests replace it.
var kvmStatus = ciutil.KVMStatus

// guestOptions are the options that `emulate` and `launch` share.
type guestOptions struct {
	output      string
	toolsDir    string
	nonce       string
	keyHash     string
	userData    string
	evidenceOut string
	qemu        string
	memory      int
	timeout     time.Duration
	// For `launch` on an SEV-SNP host.
	cbitpos         int
	reducedPhysBits int
	// For `launch` on a TDX host.
	quoteGeneration string
}

func (options *guestOptions) register(flags *flag.FlagSet, command string) {
	flags.StringVar(&options.output, "output", "output", "output directory")
	flags.StringVar(&options.toolsDir, "tools-dir", ".tools", "directory for the evidence and the emulation chain")
	flags.StringVar(&options.nonce, "nonce", "", "nonce of the request, 16 to 64 bytes in hexadecimal; random when omitted")
	flags.StringVar(&options.keyHash, "key-hash", "", "32-byte hash of a key to bind into the report, in hexadecimal")
	flags.StringVar(&options.userData, "user-data", "", "file whose content is bound into the report")
	flags.StringVar(&options.evidenceOut, "evidence-out", "", "write the evidence document to this file")
	flags.StringVar(&options.qemu, "qemu", ciutil.DefaultQEMU, "QEMU binary")
	flags.IntVar(&options.memory, "memory", 0, fmt.Sprintf("guest memory in MiB (default %d, or the minimum that the output records when that is more)", launch.DefaultMemoryMiB))
	flags.DurationVar(&options.timeout, "timeout", 10*time.Minute, "stop the guest after this time")
	if command == "launch" {
		flags.IntVar(&options.cbitpos, "cbitpos", 51, "position of the memory encryption bit on the host")
		flags.IntVar(&options.reducedPhysBits, "reduced-phys-bits", 1, "physical address bits that memory encryption takes on the host")
		flags.StringVar(&options.quoteGeneration, "quote-generation", "", "quote generation service of a TDX host: unix:PATH or vsock:CID:PORT (default unix:"+launch.QuoteGenerationUnixSocket+" when that socket exists, otherwise "+launch.QuoteGenerationVsock+")")
	}
}

// parseGuestCommand parses `<target|dir> [options]` and returns the output
// directory and the request to hand to the guest. The code is non-zero on a
// usage error.
func parseGuestCommand(command string, args []string, stderr io.Writer) (guestOptions, string, attest.Request, int) {
	var positional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		args = args[1:]
	}
	var options guestOptions
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	options.register(flags, command)
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return options, "", attest.Request{}, -1
		}
		return options, "", attest.Request{}, 2
	}
	positional = append(positional, flags.Args()...)
	if len(positional) != 1 {
		fmt.Fprintf(stderr, "%s requires one target or output directory\n", command)
		return options, "", attest.Request{}, 2
	}
	if options.timeout <= 0 {
		fmt.Fprintln(stderr, "--timeout must be positive")
		return options, "", attest.Request{}, 2
	}
	if options.memory < 0 {
		fmt.Fprintln(stderr, "--memory must be positive")
		return options, "", attest.Request{}, 2
	}
	if command == "launch" && options.quoteGeneration != "" {
		if _, err := launch.QuoteGenerationSocket(options.quoteGeneration); err != nil {
			fmt.Fprintln(stderr, err)
			return options, "", attest.Request{}, 2
		}
	}
	request, err := parseRequestOptions(options.nonce, options.keyHash, options.userData, false)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return options, "", attest.Request{}, 2
	}
	if len(request.Nonce) == 0 {
		request.Nonce = make([]byte, 32)
		if _, err := rand.Read(request.Nonce); err != nil {
			fmt.Fprintf(stderr, "generate a nonce: %v\n", err)
			return options, "", attest.Request{}, 1
		}
	}
	dir, err := resolveArtifactOutputDir(options.output, positional[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return options, "", attest.Request{}, 2
	}
	return options, dir, request, 0
}

// bootGuest boots the output with a request disk and returns the evidence
// that the guest printed on its console. The guest console is copied to
// stdout while it runs.
func bootGuest(ctx context.Context, output launch.Output, qemu string, options guestOptions, launchOptions launch.Options, request attest.Request, workDir string, stdout, stderr io.Writer) (attest.Evidence, int) {
	launchOptions.MemoryMiB = options.memory
	launchOptions.RequestDisk = filepath.Join(workDir, "request.img")
	if err := attest.WriteRequestDisk(launchOptions.RequestDisk, request); err != nil {
		fmt.Fprintln(stderr, err)
		return attest.Evidence{}, 1
	}
	args, err := output.QEMUArgs(launchOptions)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return attest.Evidence{}, 2
	}
	runContext, cancel := context.WithTimeout(ctx, options.timeout)
	defer cancel()
	console, runErr := launch.Run(runContext, qemu, args, stdout)
	if len(console) > 0 && console[len(console)-1] != '\n' {
		fmt.Fprintln(stdout)
	}
	evidence, extractErr := attest.ExtractEvidence(console)
	stopped := errors.Is(runErr, context.DeadlineExceeded) || errors.Is(runErr, context.Canceled)
	if runErr != nil && !stopped {
		fmt.Fprintln(stderr, runErr)
		return attest.Evidence{}, 1
	}
	if extractErr != nil {
		if stopped {
			fmt.Fprintf(stderr, "the guest was stopped before it printed evidence (--timeout %s)\n", options.timeout)
		} else {
			fmt.Fprintln(stderr, "the guest printed no evidence on its console; an image that carries the teesta guest tool prints it for the attached request disk")
		}
		return attest.Evidence{}, 1
	}
	if stopped {
		fmt.Fprintln(stderr, "Stopped the guest; its evidence was printed before that")
	}
	if !bytes.Equal(evidence.Nonce, request.Nonce) {
		fmt.Fprintln(stderr, "the evidence on the console answers another request than the one attached")
		return attest.Evidence{}, 1
	}
	return evidence, 0
}

// writeGuestEvidence stores the evidence and prints the command that
// verifies it against the build.
func writeGuestEvidence(evidence attest.Evidence, request attest.Request, dir string, options guestOptions, emulationRoot string, platformOnly bool, stdout, stderr io.Writer) int {
	path := options.evidenceOut
	if path == "" {
		// Evidence from the TEE of the host is kept apart from emulated evidence.
		directory := "attestation"
		if emulationRoot != "" {
			directory = "emulation"
		}
		path = filepath.Join(options.toolsDir, directory, filepath.Base(dir)+"-evidence.json")
	}
	if err := attest.WriteEvidence(path, evidence); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	verify := []string{"teesta", "verify", dir, "--evidence", path, "--nonce", hex.EncodeToString(request.Nonce)}
	if platformOnly {
		verify = []string{"teesta", "attest", "inspect", path, "--nonce", hex.EncodeToString(request.Nonce)}
	}
	if len(request.KeyHash) != 0 {
		verify = append(verify, "--key-hash", hex.EncodeToString(request.KeyHash))
	}
	styles := ui.New(stdout)
	if emulationRoot != "" {
		verify = append(verify, "--emulation-root", emulationRoot)
		fmt.Fprintln(stdout, styles.Success(fmt.Sprintf("Wrote %s evidence to %s; it is signed by a test-only chain and NOT rooted in hardware", evidence.TEE, path)))
	} else {
		fmt.Fprintln(stdout, styles.Success(fmt.Sprintf("Wrote %s evidence to %s", evidence.TEE, path)))
	}
	if platformOnly {
		fmt.Fprintln(stdout, "Inspect it at platform level; it states no measurement of this image:")
		fmt.Fprintf(stdout, "  %s\n", strings.Join(verify, " "))
		return 0
	}
	fmt.Fprintln(stdout, "Verify it against the signed build, with the identity of its signer:")
	fmt.Fprintf(stdout, "  %s --certificate-identity IDENTITY --certificate-oidc-issuer ISSUER\n", strings.Join(verify, " "))
	return 0
}

func runEmulate(args []string, stdout, stderr io.Writer) int {
	options, dir, request, code := parseGuestCommand("emulate", args, stderr)
	if code != 0 {
		if code < 0 {
			return 0
		}
		return code
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	qemu, version, err := ciutil.CheckQEMUExecutable(ctx, options.qemu)
	if err != nil {
		fmt.Fprintf(stderr, "%v; install QEMU for x86-64 guests or pass --qemu PATH\n", err)
		return 1
	}
	output, err := launch.Load(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// An output that boots from its disk is made for services that measure
	// it with their own firmware. The emulator has no measurement to state for
	// it, so its evidence can be appraised at platform level only.
	platformOnly := output.Config.BootsDisk()
	tee := output.Config.TEE
	if platformOnly {
		tee = launch.TEESEVSNP
	}
	// The image carries collectors for several TEEs, and each of them takes
	// the emulator port when its own interface is missing. The request names
	// the TEE that this emulator signs for.
	request.TEE = tee
	chainDir := filepath.Join(options.toolsDir, "emulation", tee)
	var signer *emulate.Signer
	var root, stated string
	if tee == launch.TEETDX {
		measurements, err := attest.ReadMeasurements(filepath.Join(dir, "measurements.json"))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		// The registers that the build computed; the others are zero, because
		// nothing measures the guest.
		values := map[string]string{}
		var names []string
		for _, name := range []string{"MRTD", "RTMR1", "RTMR2"} {
			if measurement := measurements.Measurements[name]; measurement.Status == "computed" {
				values[name] = measurement.Value
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			fmt.Fprintf(stderr, "%s records no computed MRTD, RTMR1 or RTMR2; the emulator has no measurement to state\n", dir)
			return 1
		}
		registers, err := emulate.ParseTDXMeasurements(values)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		chain, err := emulate.LoadOrCreateTDXChain(chainDir, time.Now())
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if signer, err = emulate.NewTDXSigner(chain, registers); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		root, stated = chain.Root, "the recorded "+strings.Join(names, ", ")+", and zeros for the other registers"
	} else {
		launchDigest := strings.Repeat("00", 48)
		if !platformOnly {
			measurements, err := attest.ReadMeasurements(filepath.Join(dir, "measurements.json"))
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			digest := measurements.Measurements["LAUNCH_DIGEST"]
			if digest.Status != "computed" {
				fmt.Fprintf(stderr, "%s records no computed LAUNCH_DIGEST; the emulator has no measurement to state\n", dir)
				return 1
			}
			launchDigest = digest.Value
		}
		chain, err := emulate.LoadOrCreateSNPChain(chainDir, time.Now())
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if signer, err = emulate.NewSNPSigner(chain, launchDigest); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		root, stated = chain.Root, "the recorded LAUNCH_DIGEST"
	}
	// The socket path must be short, so it does not go under --tools-dir.
	workDir, err := os.MkdirTemp("", "teesta-emulate-")
	if err != nil {
		fmt.Fprintf(stderr, "create a working directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(workDir)
	socket := filepath.Join(workDir, "emulator.sock")
	listener, err := emulate.Listen(socket)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	serveContext, stopSigner := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		signer.Serve(serveContext, listener)
		close(served)
	}()
	defer func() {
		stopSigner()
		<-served
	}()

	kvm, kvmDetail := kvmStatus()
	accelerator := "KVM"
	if !kvm {
		accelerator = "TCG software emulation, which is slow (" + kvmDetail + ")"
	}
	if platformOnly {
		fmt.Fprintf(stderr, "Booting the disk of %s under QEMU %s with %s\n", dir, version, accelerator)
		fmt.Fprintf(stderr, "The guest runs outside a TEE. Its reports are %s reports signed by the test-only chain %s; they state a launch digest of zeros, because no service measures this boot. The evidence can be inspected at platform level only\n", tee, root)
	} else {
		fmt.Fprintf(stderr, "Emulating %s for %s under QEMU %s with %s\n", tee, dir, version, accelerator)
		fmt.Fprintf(stderr, "The guest runs outside a TEE. Its reports are signed by the test-only chain %s and state %s; nothing measures the guest\n", root, stated)
	}

	evidence, code := bootGuest(ctx, output, qemu, options, launch.Options{Mode: launch.ModeEmulate, KVM: kvm, EmulatorSocket: socket}, request, workDir, stdout, stderr)
	if code != 0 {
		return code
	}
	if signer.Reports() == 0 {
		fmt.Fprintln(stderr, "the guest printed evidence that this emulator did not sign")
		return 1
	}
	return writeGuestEvidence(evidence, request, dir, options, root, platformOnly, stdout, stderr)
}
