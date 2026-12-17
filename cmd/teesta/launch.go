package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/shore-technologies/teesta/internal/ciutil"
	"github.com/shore-technologies/teesta/internal/launch"
)

// sevSNPParameter is the KVM parameter that says whether the host can run
// SEV-SNP guests. Tests replace it.
var sevSNPParameter = "/sys/module/kvm_amd/parameters/sev_snp"

// sevSNPHostRequirements are what a host needs to launch an SEV-SNP guest.
// The launch never falls back to emulation when one is missing.
func sevSNPHostRequirements(qemu string) []ciutil.Requirement {
	return []ciutil.Requirement{
		{
			Name: "SEV-SNP host support",
			Check: func(context.Context) error {
				value, err := os.ReadFile(sevSNPParameter)
				if err != nil {
					return fmt.Errorf("this host has no SEV-SNP support in KVM (%s is missing)", sevSNPParameter)
				}
				if enabled := strings.TrimSpace(string(value)); enabled != "Y" && enabled != "1" {
					return fmt.Errorf("SEV-SNP is disabled in KVM (%s is %q)", sevSNPParameter, enabled)
				}
				return nil
			},
			Fix: "use an AMD EPYC host with SEV-SNP enabled in the firmware and a host kernel with SEV-SNP support",
		},
		{
			Name: "KVM",
			Check: func(context.Context) error {
				if usable, detail := kvmStatus(); !usable {
					return fmt.Errorf("%s", detail)
				}
				return nil
			},
			Fix: "give this user access to /dev/kvm",
		},
		{
			Name: "QEMU SEV-SNP support",
			Check: func(ctx context.Context) error {
				supported, err := ciutil.QEMUHasObject(ctx, qemu, "sev-snp-guest")
				if err != nil {
					return err
				}
				if !supported {
					return fmt.Errorf("%s has no sev-snp-guest object", qemu)
				}
				return nil
			},
			Fix: "use QEMU 9.1 or later",
		},
	}
}

// tdxParameter is the KVM parameter that says whether the host can run TDX
// guests. Tests replace it.
var tdxParameter = "/sys/module/kvm_intel/parameters/tdx"

// quoteGenerationUnixSocket is where the quote generation service listens
// when it is configured for a Unix socket. Tests replace it.
var quoteGenerationUnixSocket = launch.QuoteGenerationUnixSocket

// resolveQuoteGeneration returns the address of the quote generation
// service: the one given, or the Unix socket of the service when it exists,
// or the vsock port that the packaged service listens on.
func resolveQuoteGeneration(address string) string {
	if address != "" {
		return address
	}
	if info, err := os.Stat(quoteGenerationUnixSocket); err == nil && info.Mode()&os.ModeSocket != 0 {
		return "unix:" + quoteGenerationUnixSocket
	}
	return launch.QuoteGenerationVsock
}

// tdxHostRequirements are what a host needs to launch a TDX guest that can
// obtain a quote. The launch never falls back to emulation when one is
// missing.
func tdxHostRequirements(qemu, quoteGeneration string) []ciutil.Requirement {
	return []ciutil.Requirement{
		{
			Name: "TDX host support",
			Check: func(context.Context) error {
				value, err := os.ReadFile(tdxParameter)
				if err != nil {
					return fmt.Errorf("this host has no TDX support in KVM (%s is missing)", tdxParameter)
				}
				if enabled := strings.TrimSpace(string(value)); enabled != "Y" && enabled != "1" {
					return fmt.Errorf("TDX is disabled in KVM (%s is %q)", tdxParameter, enabled)
				}
				return nil
			},
			Fix: "use an Intel Xeon host with TDX enabled in the firmware, the TDX module loaded and a host kernel with TDX support",
		},
		{
			Name: "KVM",
			Check: func(context.Context) error {
				if usable, detail := kvmStatus(); !usable {
					return fmt.Errorf("%s", detail)
				}
				return nil
			},
			Fix: "give this user access to /dev/kvm",
		},
		{
			Name: "QEMU TDX support",
			Check: func(ctx context.Context) error {
				supported, err := ciutil.QEMUHasObject(ctx, qemu, "tdx-guest")
				if err != nil {
					return err
				}
				if !supported {
					return fmt.Errorf("%s has no tdx-guest object", qemu)
				}
				return nil
			},
			Fix: "use QEMU 10.1 or later, or the QEMU of a distribution with TDX host support",
		},
		{
			Name: "quote generation service",
			Check: func(context.Context) error {
				path, isUnix := strings.CutPrefix(quoteGeneration, "unix:")
				if !isUnix {
					// A vsock port of the host cannot be probed from the host. A
					// guest whose quote request finds no service prints no evidence.
					return nil
				}
				info, err := os.Stat(path)
				if err != nil {
					return fmt.Errorf("the quote generation service has no socket at %s", path)
				}
				if info.Mode()&os.ModeSocket == 0 {
					return fmt.Errorf("%s is not a socket", path)
				}
				return nil
			},
			Fix: "install and start Intel's quote generation service (qgsd), or pass its address with --quote-generation",
		},
	}
}

func runLaunch(args []string, stdout, stderr io.Writer) int {
	options, dir, request, code := parseGuestCommand("launch", args, stderr)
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
	if output.Config.BootsDisk() {
		fmt.Fprintf(stderr, "%s is a disk image for services that boot it with their own firmware; it has no launch parameters for the TEE of a host. `teesta emulate %s` boots it outside a TEE\n", dir, dir)
		return 1
	}
	config := output.Config
	requirements := sevSNPHostRequirements(qemu)
	if config.TEE == launch.TEETDX {
		options.quoteGeneration = resolveQuoteGeneration(options.quoteGeneration)
		requirements = tdxHostRequirements(qemu, options.quoteGeneration)
	}
	if err := ciutil.CheckRequirements(ctx, requirements...); err != nil {
		fmt.Fprintln(stderr, err)
		fmt.Fprintf(stderr, "teesta launch runs the guest in the TEE of the host only; `teesta emulate %s` boots it outside a TEE\n", dir)
		return 1
	}
	workDir, err := os.MkdirTemp("", "teesta-launch-")
	if err != nil {
		fmt.Fprintf(stderr, "create a working directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(workDir)

	// The image carries collectors for several TEEs; the request names the one of this host.
	request.TEE = config.TEE
	if config.TEE == launch.TEETDX {
		fmt.Fprintf(stderr, "Launching %s as a TDX guest under QEMU %s: %d vCPU, firmware %s, at least %d MiB of memory, quote generation service %s\n",
			dir, version, config.VCPUs, config.Firmware, config.MinMemoryMiB, options.quoteGeneration)
	} else {
		fmt.Fprintf(stderr, "Launching %s as an %s guest under QEMU %s: %d vCPU of type %s, firmware %s, kernel hashes %t\n",
			dir, strings.ToUpper(config.TEE), version, config.VCPUs, config.CPUModel, config.Firmware, config.KernelHashes)
	}
	evidence, code := bootGuest(ctx, output, qemu, options, launch.Options{
		Mode: launch.ModeHost, KVM: true, CBitPos: options.cbitpos, ReducedPhysBits: options.reducedPhysBits,
		QuoteGeneration: options.quoteGeneration,
	}, request, workDir, stdout, stderr)
	if code != 0 {
		return code
	}
	return writeGuestEvidence(evidence, request, dir, options, "", false, stdout, stderr)
}
