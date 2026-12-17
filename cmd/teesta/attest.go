package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shore-technologies/teesta/internal/anchor"
	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/azurevtpm"
	"github.com/shore-technologies/teesta/internal/attest/cca"
	"github.com/shore-technologies/teesta/internal/attest/nitro"
	"github.com/shore-technologies/teesta/internal/attest/nitrotpm"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp"
	"github.com/shore-technologies/teesta/internal/attest/tdx"
	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
	"github.com/shore-technologies/teesta/internal/ui"
)

func init() {
	if err := attest.RegisterCollector(sevsnp.NewCollector()); err != nil {
		panic(err)
	}
	if err := attest.RegisterAppraiser(sevsnp.NewAppraiser()); err != nil {
		panic(err)
	}
	if err := attest.RegisterCollector(cca.NewCollector()); err != nil {
		panic(err)
	}
	if err := attest.RegisterAppraiser(cca.NewAppraiser()); err != nil {
		panic(err)
	}
	if err := attest.RegisterCollector(nitro.NewCollector()); err != nil {
		panic(err)
	}
	if err := attest.RegisterAppraiser(nitro.NewAppraiser()); err != nil {
		panic(err)
	}
	if err := attest.RegisterCollector(nitrotpm.NewCollector()); err != nil {
		panic(err)
	}
	if err := attest.RegisterAppraiser(nitrotpm.NewAppraiser()); err != nil {
		panic(err)
	}
	if err := attest.RegisterCollector(azurevtpm.NewCollector()); err != nil {
		panic(err)
	}
	if err := attest.RegisterAppraiser(azurevtpm.NewAppraiser()); err != nil {
		panic(err)
	}
	if err := attest.RegisterCollector(tdx.NewCollector()); err != nil {
		panic(err)
	}
	if err := attest.RegisterAppraiser(tdx.NewAppraiser()); err != nil {
		panic(err)
	}
}

// selectCollector finds the TEE interface of the machine. Tests replace it.
var selectCollector = attest.SelectCollector

// requestDevices lists the block devices that may hold a request disk.
var requestDevices = func() []string {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil
	}
	devices := make([]string, 0, len(entries))
	for _, entry := range entries {
		devices = append(devices, filepath.Join("/dev", entry.Name()))
	}
	sort.Strings(devices)
	return devices
}

const requestAuto = "auto"

// requestPollInterval is the pause between two looks for a request disk.
var requestPollInterval = 200 * time.Millisecond

func runAttest(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printAttestUsage(stdout)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	switch args[0] {
	case "evidence":
		return runAttestEvidence(args[1:], stdout, stderr)
	case "request":
		return runAttestRequest(args[1:], stdout, stderr)
	case "inspect":
		return runAttestInspect(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown attest command %q\n", args[0])
		printAttestUsage(stderr)
		return 2
	}
}

func printAttestUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: teesta attest <evidence|request|inspect> [options]")
	fmt.Fprintln(w, "  evidence --nonce HEX | --request DEVICE|FILE|auto | --vsock CID:PORT [--wait DURATION] [--tee NAME] [--key-hash HEX] [--user-data FILE] [--out FILE]")
	fmt.Fprintln(w, "      collect evidence from the TEE of this machine; without --out it is printed between console markers,")
	fmt.Fprintln(w, "      and with --vsock the request comes from, and the evidence goes to, a listener on that vsock port")
	fmt.Fprintln(w, "  request --nonce HEX [--key-hash HEX] [--user-data FILE] [--tee NAME] --out FILE")
	fmt.Fprintln(w, "      write a request disk image to attach to a guest")
	fmt.Fprintln(w, "  request --nonce HEX [...] --serve-vsock PORT [--timeout DURATION] --out FILE")
	fmt.Fprintln(w, "      hand the request to a guest that connects to the vsock port, and write its evidence to FILE")
	fmt.Fprintln(w, "  inspect <evidence> [--nonce HEX] [--key-hash HEX] [--emulation-root FILE | --allow-unsigned] [--collateral DIR] [--min-tcb HEX] [--result FILE]")
	fmt.Fprintln(w, "      appraise evidence at platform level, without an image")
}

func parseHexOption(name, value string, minimum, maximum int) ([]byte, error) {
	decoded, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(value), "0x"))
	if err != nil {
		return nil, fmt.Errorf("%s must be hexadecimal", name)
	}
	if len(decoded) < minimum || len(decoded) > maximum {
		if minimum == maximum {
			return nil, fmt.Errorf("%s must be %d bytes (%d hexadecimal digits)", name, minimum, 2*minimum)
		}
		return nil, fmt.Errorf("%s must be between %d and %d bytes", name, minimum, maximum)
	}
	return decoded, nil
}

func parseNonce(value string) ([]byte, error) {
	return parseHexOption("--nonce", value, 16, 64)
}

func parseKeyHash(value string) ([]byte, error) {
	return parseHexOption("--key-hash", value, attest.KeyHashSize, attest.KeyHashSize)
}

// teeNames lists the TEEs whose evidence this binary collects.
func teeNames() []string {
	collectors := attest.Collectors()
	names := make([]string, 0, len(collectors))
	for _, collector := range collectors {
		names = append(names, collector.TEE())
	}
	return names
}

// checkTEEName accepts no name or the name of a TEE that this binary
// collects evidence of.
func checkTEEName(name string) error {
	if name == "" {
		return nil
	}
	if _, known := attest.CollectorFor(name); !attest.ValidTEEName(name) || !known {
		return fmt.Errorf("unknown --tee %q; the names are: %s", name, strings.Join(teeNames(), ", "))
	}
	return nil
}

// parseRequestOptions builds a request from --nonce, --key-hash and
// --user-data. An empty nonce is allowed only when requireNonce is false.
func parseRequestOptions(nonce, keyHash, userData string, requireNonce bool) (attest.Request, error) {
	var request attest.Request
	var err error
	if nonce != "" {
		if request.Nonce, err = parseNonce(nonce); err != nil {
			return request, err
		}
	} else if requireNonce {
		return request, fmt.Errorf("--nonce is required")
	}
	if keyHash != "" {
		if request.KeyHash, err = parseKeyHash(keyHash); err != nil {
			return request, err
		}
	}
	if userData != "" {
		if request.UserData, err = os.ReadFile(userData); err != nil {
			return request, fmt.Errorf("read --user-data: %w", err)
		}
	}
	return request, nil
}

// vsockAcceptor is the listening side of a vsock port.
type vsockAcceptor interface {
	Accept(ctx context.Context) (io.ReadWriteCloser, uint32, error)
	Close() error
}

// dialVsock and listenVsock open vsock sockets. Tests replace them.
var (
	dialVsock   = attest.DialVsock
	listenVsock = func(port uint32) (vsockAcceptor, error) { return attest.ListenVsock(port) }
)

// parseVsockPort parses a vsock port number.
func parseVsockPort(value string) (uint32, error) {
	port, err := strconv.ParseUint(value, 10, 32)
	if err != nil || port == 0 || port == math.MaxUint32 {
		return 0, fmt.Errorf("invalid vsock port %q", value)
	}
	return uint32(port), nil
}

// parseVsockAddress parses CID:PORT.
func parseVsockAddress(value string) (uint32, uint32, error) {
	cidText, portText, found := strings.Cut(value, ":")
	if !found {
		return 0, 0, fmt.Errorf("--vsock takes CID:PORT, got %q", value)
	}
	cid, err := strconv.ParseUint(cidText, 10, 32)
	if err != nil || cid == math.MaxUint32 {
		return 0, 0, fmt.Errorf("invalid vsock CID %q", cidText)
	}
	port, err := parseVsockPort(portText)
	if err != nil {
		return 0, 0, err
	}
	return uint32(cid), port, nil
}

// mergeRequest completes a request that a launcher handed over with what the
// options of the guest tool add: a key hash when the request has none, and
// the TEE when the request names none. A conflict is an error.
func mergeRequest(received attest.Request, keyHash []byte, tee string) (attest.Request, error) {
	if len(keyHash) != 0 && len(received.KeyHash) != 0 && !bytes.Equal(keyHash, received.KeyHash) {
		return received, errors.New("--key-hash differs from the key hash of the request")
	}
	if len(received.KeyHash) == 0 {
		received.KeyHash = keyHash
	}
	if tee != "" && received.TEE != "" && tee != received.TEE {
		return received, fmt.Errorf("--tee %s differs from the TEE of the request, %s", tee, received.TEE)
	}
	if received.TEE == "" {
		received.TEE = tee
	}
	return received, nil
}

// collectEvidence collects evidence for a request from the TEE that the
// request names, or from the first usable one.
func collectEvidence(ctx context.Context, request attest.Request, stderr io.Writer) (attest.Evidence, error) {
	collector, err := selectCollector(request.TEE)
	if err != nil {
		return attest.Evidence{}, err
	}
	_, detail := collector.Available()
	fmt.Fprintf(stderr, "Collecting %s evidence: %s\n", collector.TEE(), detail)
	evidence, err := attest.CollectEvidence(ctx, collector, request)
	if err != nil {
		return attest.Evidence{}, fmt.Errorf("collect %s evidence: %w", collector.TEE(), err)
	}
	return evidence, nil
}

func runAttestEvidence(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("attest evidence", flag.ContinueOnError)
	flags.SetOutput(stderr)
	nonce := flags.String("nonce", "", "nonce of the verifier, 16 to 64 bytes in hexadecimal")
	keyHash := flags.String("key-hash", "", "32-byte hash of a key to bind into the report, in hexadecimal")
	userData := flags.String("user-data", "", "file whose content is bound into the report")
	requestPath := flags.String("request", "", "request disk image or device, or auto to look for an attached request disk")
	vsock := flags.String("vsock", "", "CID:PORT of a vsock listener that hands out the request and takes the evidence, for a guest without a disk or a console")
	tee := flags.String("tee", "", "TEE whose evidence to collect ("+strings.Join(teeNames(), ", ")+"); the first usable interface when omitted")
	out := flags.String("out", "", "write the evidence document to this file instead of the console")
	wait := flags.Duration("wait", 0, "how long to wait for a request disk (--request auto) or for the listener (--vsock)")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(flags.Args(), " "))
		return 2
	}
	if *wait < 0 || (*wait > 0 && *requestPath != requestAuto && *vsock == "") {
		fmt.Fprintln(stderr, "--wait takes a positive duration and applies to --request auto and --vsock only")
		return 2
	}
	sources := 0
	for _, source := range []string{*nonce, *requestPath, *vsock} {
		if source != "" {
			sources++
		}
	}
	if sources != 1 {
		fmt.Fprintln(stderr, "attest evidence requires exactly one of --nonce, --request and --vsock")
		return 2
	}
	if *nonce == "" && *userData != "" {
		fmt.Fprintln(stderr, "--user-data cannot be combined with --request or --vsock; the request carries the user data")
		return 2
	}
	if *vsock != "" && *out != "" {
		fmt.Fprintln(stderr, "--out cannot be combined with --vsock; the evidence goes back over the connection")
		return 2
	}
	if err := checkTEEName(*tee); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	request, err := parseRequestOptions(*nonce, *keyHash, *userData, false)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	request.TEE = *tee
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if *vsock != "" {
		cid, port, err := parseVsockAddress(*vsock)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		// Without --wait there is one attempt to connect.
		dialContext, cancelDial := context.WithTimeout(ctx, max(*wait, time.Millisecond))
		connection, err := dialVsock(dialContext, cid, port)
		cancelDial()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer connection.Close()
		var sent string
		err = attest.AnswerRequest(ctx, connection, func(received attest.Request) (attest.Evidence, error) {
			merged, err := mergeRequest(received, request.KeyHash, request.TEE)
			if err != nil {
				return attest.Evidence{}, err
			}
			evidence, err := collectEvidence(ctx, merged, stderr)
			sent = evidence.TEE
			return evidence, err
		})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stderr, "Sent %s evidence to vsock %d:%d\n", sent, cid, port)
		return 0
	}

	if *requestPath != "" {
		path := *requestPath
		if path == requestAuto {
			path = ""
			// Storage drivers that were loaded as modules find their disks
			// a moment after they are loaded.
			for deadline := time.Now().Add(*wait); ; time.Sleep(requestPollInterval) {
				for _, device := range requestDevices() {
					if attest.IsRequestDisk(device) {
						path = device
						break
					}
				}
				if path != "" || !time.Now().Before(deadline) {
					break
				}
			}
			if path == "" {
				fmt.Fprintln(stderr, "No request disk is attached; no evidence was produced")
				return 0
			}
		}
		fromDisk, err := attest.ReadRequest(path)
		if err != nil {
			fmt.Fprintf(stderr, "read request %s: %v\n", path, err)
			return 1
		}
		if request, err = mergeRequest(fromDisk, request.KeyHash, request.TEE); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	evidence, err := collectEvidence(ctx, request, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *out != "" {
		if err := attest.WriteEvidence(*out, evidence); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stderr, "Wrote %s evidence to %s\n", evidence.TEE, *out)
		return 0
	}
	framed, err := attest.EncodeConsole(evidence)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if _, err := stdout.Write(framed); err != nil {
		fmt.Fprintf(stderr, "write evidence: %v\n", err)
		return 1
	}
	return 0
}

func runAttestRequest(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("attest request", flag.ContinueOnError)
	flags.SetOutput(stderr)
	nonce := flags.String("nonce", "", "nonce of the verifier, 16 to 64 bytes in hexadecimal")
	keyHash := flags.String("key-hash", "", "32-byte hash of a key to bind into the report, in hexadecimal")
	userData := flags.String("user-data", "", "file whose content is bound into the report")
	tee := flags.String("tee", "", "TEE whose evidence the guest is to collect ("+strings.Join(teeNames(), ", ")+"); its first usable interface when omitted")
	serveVsock := flags.String("serve-vsock", "", "vsock PORT on which to hand the request to a guest that connects and to take its evidence")
	timeout := flags.Duration("timeout", 5*time.Minute, "with --serve-vsock, how long to wait for the guest")
	out := flags.String("out", "", "request disk image to write, or with --serve-vsock the file for the evidence of the guest")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(flags.Args(), " "))
		return 2
	}
	if *out == "" {
		fmt.Fprintln(stderr, "attest request requires --out FILE")
		return 2
	}
	if err := checkTEEName(*tee); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "--timeout must be positive")
		return 2
	}
	request, err := parseRequestOptions(*nonce, *keyHash, *userData, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	request.TEE = *tee
	styles := ui.New(stdout)
	if *serveVsock == "" {
		if err := attest.WriteRequestDisk(*out, request); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, styles.Success(fmt.Sprintf("Wrote request disk %s for nonce %s", *out, hex.EncodeToString(request.Nonce))))
		return 0
	}

	port, err := parseVsockPort(*serveVsock)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	listener, err := listenVsock(port)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer listener.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, cancelTimeout := context.WithTimeout(ctx, *timeout)
	defer cancelTimeout()
	fmt.Fprintf(stderr, "Waiting on vsock port %d for a guest to ask for the request with nonce %s\n", port, hex.EncodeToString(request.Nonce))
	connection, peer, err := listener.Accept(ctx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintf(stderr, "no guest connected to vsock port %d within %s\n", port, *timeout)
		} else {
			fmt.Fprintln(stderr, err)
		}
		return 1
	}
	defer connection.Close()
	evidence, err := attest.OfferRequest(ctx, connection, request)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("the guest with CID %d did not answer within %s", peer, *timeout)
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := attest.WriteEvidence(*out, evidence); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, styles.Success(fmt.Sprintf("Wrote %s evidence of the guest with CID %d to %s", evidence.TEE, peer, *out)))
	return 0
}

// evidenceOptions are the options shared by `verify --evidence` and
// `attest inspect`.
type evidenceOptions struct {
	Evidence      string
	Nonce         string
	KeyHash       string
	EmulationRoot string
	Collateral    string
	MinimumTCB    string
	Result        string
	Service       string
	AllowUnsigned bool
	References    mapFlag
}

func (options *evidenceOptions) register(flags *flag.FlagSet, verify bool) {
	flags.StringVar(&options.Nonce, "nonce", "", "nonce the evidence was requested with, in hexadecimal")
	flags.StringVar(&options.KeyHash, "key-hash", "", "32-byte key hash that the report must bind, in hexadecimal")
	flags.StringVar(&options.EmulationRoot, "emulation-root", "", "PEM file of a test-only chain or root, or of the platform public key (CCA); the verdict is then not rooted in hardware")
	flags.BoolVar(&options.AllowUnsigned, "allow-unsigned", false, "accept evidence that an emulator issued without a verifiable signature; the verdict is then rooted in nothing")
	flags.StringVar(&options.Collateral, "collateral", "", "directory of vendor collateral to use instead of the network")
	flags.StringVar(&options.MinimumTCB, "min-tcb", "", "minimum TCB version that the report must state")
	flags.StringVar(&options.Result, "result", "", "write the verdict to this file as JSON")
	if verify {
		flags.StringVar(&options.Evidence, "evidence", "", "evidence document or console log to verify against this build")
		flags.StringVar(&options.Service, "service", "", "service whose evidence this is, for an output with service profiles")
		flags.Var(&options.References, "reference", "NAME=HEX value for a measurement that the build recorded as not computed (repeatable)")
	}
}

// used reports whether any runtime option was given.
func (options evidenceOptions) used() bool {
	return options.Evidence != "" || options.Nonce != "" || options.KeyHash != "" || options.EmulationRoot != "" ||
		options.Collateral != "" || options.MinimumTCB != "" || options.Result != "" || options.Service != "" || options.AllowUnsigned ||
		len(options.References) != 0
}

// resolve turns the options into appraisal options and the expected nonce,
// which is nil when no nonce was given. Every error is a usage error.
func (options evidenceOptions) resolve(toolsDir string) (attest.Options, []byte, error) {
	resolved := attest.Options{ToolsDir: toolsDir, MinimumTCB: options.MinimumTCB, References: options.References, AllowUnsigned: options.AllowUnsigned}
	if options.AllowUnsigned && options.EmulationRoot != "" {
		return resolved, nil, errors.New("--allow-unsigned and --emulation-root cannot be combined: evidence is either unsigned or signed by the given chain")
	}
	var nonce []byte
	var err error
	if options.Nonce != "" {
		if nonce, err = parseNonce(options.Nonce); err != nil {
			return resolved, nil, err
		}
	}
	if options.KeyHash != "" {
		if resolved.KeyHash, err = parseKeyHash(options.KeyHash); err != nil {
			return resolved, nil, err
		}
	}
	if options.EmulationRoot != "" {
		if resolved.EmulationRoot, err = os.ReadFile(options.EmulationRoot); err != nil {
			return resolved, nil, fmt.Errorf("read --emulation-root: %w", err)
		}
		if len(bytes.TrimSpace(resolved.EmulationRoot)) == 0 {
			return resolved, nil, fmt.Errorf("--emulation-root %s is empty", options.EmulationRoot)
		}
	}
	if options.Collateral != "" {
		info, err := os.Stat(options.Collateral)
		if err != nil || !info.IsDir() {
			return resolved, nil, fmt.Errorf("--collateral %s is not a directory", options.Collateral)
		}
		resolved.CollateralDir = options.Collateral
	}
	return resolved, nonce, nil
}

func reportVerdict(verdict attest.Verdict, resultPath string, stdout, stderr io.Writer) int {
	fmt.Fprint(stdout, verdict.Text())
	if resultPath != "" {
		if err := verdict.Write(resultPath); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if !verdict.Passed() {
		return 1
	}
	return 0
}

func runAttestInspect(args []string, stdout, stderr io.Writer) int {
	var positional []string
	if len(args) > 0 && (args[0] == "-" || !strings.HasPrefix(args[0], "-")) {
		positional = append(positional, args[0])
		args = args[1:]
	}
	flags := flag.NewFlagSet("attest inspect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	toolsDir := flags.String("tools-dir", ".tools", "directory of the vendor collateral cache")
	var options evidenceOptions
	options.register(flags, false)
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	positional = append(positional, flags.Args()...)
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "attest inspect requires one evidence file")
		return 2
	}
	appraisal, nonce, err := options.resolve(*toolsDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	evidence, err := attest.ReadEvidence(positional[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return reportVerdict(attest.Inspect(ctx, evidence, nonce, appraisal), options.Result, stdout, stderr)
}

// verifyRuntime runs the runtime links of `teesta verify` on an output
// directory whose build chain has just been verified.
func verifyRuntime(ctx context.Context, dir string, options evidenceOptions, appraisal attest.Options, nonce []byte, stdout, stderr io.Writer) int {
	expected, err := attest.ReadMeasurements(filepath.Join(dir, "measurements.json"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	evidence, err := attest.ReadEvidence(options.Evidence)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var verdict attest.Verdict
	if options.Service != "" {
		// The checksums of the output were verified with the build chain, so
		// services.json is the one that the build wrote.
		services, err := attest.ReadServices(filepath.Join(dir, attest.ServicesFilename))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		service, err := services.Select(options.Service)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		verdict = attest.VerifyService(ctx, evidence, expected, service, nonce, appraisal)
	} else {
		verdict = attest.Verify(ctx, evidence, expected, nonce, appraisal)
	}
	var entries []anchor.LogEntry
	for _, name := range []string{signing.BundleFilename, provenance.BundleFilename} {
		bundleEntries, err := anchor.EntriesFromBundle(filepath.Join(dir, name))
		if err != nil {
			fmt.Fprintf(stderr, "read transparency log entries: %v\n", err)
			return 1
		}
		entries = append(entries, bundleEntries...)
	}
	verdict.AddTransparency(entries, anchor.Default.Verify(ctx, entries))
	code := reportVerdict(verdict, options.Result, stdout, stderr)
	if code == 0 {
		subject := verdict.TEE
		if verdict.Service != "" {
			subject = verdict.Service
		}
		fmt.Fprintln(stdout, ui.New(stdout).Success(fmt.Sprintf("Verified %s evidence against %s", subject, dir)))
	} else if !verdict.Passed() {
		fmt.Fprintln(stderr, "runtime verification failed")
	}
	return code
}

// checkServiceOption checks --service against the services of the output
// directory before any verification runs. Every error is a usage error. The
// file is read again for the verdict once the checksums of the output have
// been verified.
func checkServiceOption(dir, service string) error {
	path := filepath.Join(dir, attest.ServicesFilename)
	if _, err := os.Stat(path); err != nil {
		if service != "" {
			return fmt.Errorf("--service applies to an output with service profiles; %s has no %s", dir, attest.ServicesFilename)
		}
		return nil
	}
	services, err := attest.ReadServices(path)
	if err != nil {
		return err
	}
	if service == "" {
		return fmt.Errorf("%s has service profiles; pass --service NAME to say whose evidence this is: %s", dir, strings.Join(services.Names(), ", "))
	}
	_, err = services.Select(service)
	return err
}
