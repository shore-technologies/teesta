package tdx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/google/go-configfs-tsm/configfs/configfsi"
	"github.com/google/go-configfs-tsm/configfs/linuxtsm"
	"github.com/google/go-configfs-tsm/report"
	"github.com/shore-technologies/teesta/internal/attest"
)

const TEE = "tdx"

// TSMProvider is the name under which the kernel's TDX guest driver
// (drivers/virt/coco/tdx-guest, a TSM report provider since Linux 6.7)
// registers with the TSM report interface: its module name, as the provider
// attribute of a report entry reads.
const TSMProvider = "tdx_guest"

// guestDevice is the misc device of the TDX guest driver. The driver loads
// only on a CPU with the TDX guest feature, so the device exists in a TD and
// nowhere else. Other TEEs share the configfs report interface, so that
// interface alone does not identify TDX.
const guestDevice = "/dev/tdx_guest"

// guestArch is the only architecture on which a TD runs.
const guestArch = "amd64"

// ReportProvider is the TSM report interface of the kernel in configfs
// (/sys/kernel/config/tsm/report), as go-configfs-tsm drives it.
type ReportProvider = configfsi.Client

type ProviderFactory func() (ReportProvider, error)

type Collector struct {
	provider ProviderFactory
	// guest reports why the machine is not a TDX guest, before the report
	// interface is touched.
	guest func() error
	// emulator finds the emulator port of a guest that runs outside a TEE,
	// and emulated collects a quote through it.
	emulator func() (string, bool)
	emulated func(ctx context.Context, port, tee string, binding [64]byte) ([]byte, [][]byte, error)
}

func NewCollector() *Collector {
	return &Collector{
		provider: linuxtsm.MakeClient,
		guest: func() error {
			if runtime.GOARCH != guestArch {
				return fmt.Errorf("a TDX guest is an %s machine, this is %s", guestArch, runtime.GOARCH)
			}
			if _, err := os.Stat(guestDevice); err != nil {
				return fmt.Errorf("the TDX guest device %s does not exist: this is not a TDX guest, or its tdx-guest module is not loaded", guestDevice)
			}
			return nil
		},
		emulator: attest.FindEmulatorPort,
		emulated: attest.CollectFromEmulator,
	}
}

func NewCollectorWithProvider(provider ReportProvider) *Collector {
	return &Collector{provider: func() (ReportProvider, error) { return provider, nil }}
}

func (collector *Collector) TEE() string {
	return TEE
}

func (collector *Collector) emulatorPort() (string, bool) {
	if collector.emulator == nil || collector.emulated == nil {
		return "", false
	}
	return collector.emulator()
}

// open creates a report entry and checks that the TDX guest driver serves
// it. It requests no quote: the provider attribute is readable before report
// data is written. The caller destroys the entry.
func (collector *Collector) open() (*report.OpenReport, error) {
	if collector.provider == nil {
		return nil, errors.New("TDX report provider is not configured")
	}
	if collector.guest != nil {
		if err := collector.guest(); err != nil {
			return nil, err
		}
	}
	provider, err := collector.provider()
	if err != nil {
		return nil, fmt.Errorf("no TSM report interface in configfs: %w", err)
	}
	if provider == nil {
		return nil, errors.New("TDX report provider is not configured")
	}
	entry, err := report.CreateOpenReport(provider)
	if err != nil {
		return nil, fmt.Errorf("the TSM report interface in configfs is not usable: %w", err)
	}
	name, err := entry.ReadOption("provider")
	if err != nil {
		return nil, errors.Join(fmt.Errorf("read the TSM report provider: %w", err), entry.Destroy())
	}
	if strings.TrimSpace(string(name)) != TSMProvider {
		err := fmt.Errorf("the TSM report provider is %q, not the TDX guest driver %q", strings.TrimSpace(string(name)), TSMProvider)
		return nil, errors.Join(err, entry.Destroy())
	}
	return entry, nil
}

func (collector *Collector) Available() (bool, string) {
	entry, err := collector.open()
	if err == nil {
		if err := entry.Destroy(); err != nil {
			return false, fmt.Sprintf("remove the TSM report entry: %v", err)
		}
		return true, "TDX guest report interface is available"
	}
	if port, found := collector.emulatorPort(); found {
		return true, fmt.Sprintf("no TDX guest interface; using the emulator port %s, whose quotes are signed by a test-only chain", port)
	}
	return false, fmt.Sprintf("no TDX guest interface is usable: %v", err)
}

// Collect requests a TD quote whose report data is the binding.
func (collector *Collector) Collect(ctx context.Context, binding [64]byte) ([]byte, [][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	entry, err := collector.open()
	if err != nil {
		if port, found := collector.emulatorPort(); found {
			return collector.emulated(ctx, port, TEE, binding)
		}
		return nil, nil, fmt.Errorf("open TDX guest interface: %w", err)
	}
	entry.InBlob = binding[:]
	response, err := entry.Get()
	if err := errors.Join(err, entry.Destroy()); err != nil {
		return nil, nil, fmt.Errorf("collect TDX quote: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if provider := strings.TrimSpace(response.Provider); provider != TSMProvider {
		return nil, nil, fmt.Errorf("collect TDX quote: the report was produced by %q, not by %q", provider, TSMProvider)
	}
	if len(response.OutBlob) == 0 {
		return nil, nil, errors.New("collect TDX quote: the TDX guest driver returned an empty quote")
	}
	return response.OutBlob, nil, nil
}
