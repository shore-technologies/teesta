package cca

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/google/go-configfs-tsm/configfs/configfsi"
	"github.com/google/go-configfs-tsm/configfs/linuxtsm"
	"github.com/google/go-configfs-tsm/report"
)

const TEE = "cca"

// TSMProvider is the name under which the kernel's Arm CCA guest driver
// (drivers/virt/coco/arm-cca-guest, since Linux 6.13) registers with the TSM
// report interface: its module name, as the provider attribute of a report
// entry reads.
const TSMProvider = "arm_cca_guest"

// realmArch is the only architecture on which a CCA realm runs.
const realmArch = "arm64"

// ReportProvider is the TSM report interface of the kernel in configfs
// (/sys/kernel/config/tsm/report), as go-configfs-tsm drives it.
type ReportProvider = configfsi.Client

type ProviderFactory func() (ReportProvider, error)

type Collector struct {
	provider ProviderFactory
	arch     string
}

func NewCollector() *Collector {
	return &Collector{provider: linuxtsm.MakeClient, arch: runtime.GOARCH}
}

func NewCollectorWithProvider(provider ReportProvider) *Collector {
	return &Collector{provider: func() (ReportProvider, error) { return provider, nil }, arch: realmArch}
}

func (collector *Collector) TEE() string {
	return TEE
}

// open creates a report entry and checks that the Arm CCA guest driver
// serves it. It requests no token: the provider attribute is readable before
// a challenge is written. The caller destroys the entry.
func (collector *Collector) open() (*report.OpenReport, error) {
	if collector.provider == nil {
		return nil, errors.New("CCA report provider is not configured")
	}
	if collector.arch != realmArch {
		return nil, fmt.Errorf("an Arm CCA realm is an %s guest, this is %s", realmArch, collector.arch)
	}
	provider, err := collector.provider()
	if err != nil {
		return nil, fmt.Errorf("no TSM report interface in configfs: %w", err)
	}
	if provider == nil {
		return nil, errors.New("CCA report provider is not configured")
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
		err := fmt.Errorf("the TSM report provider is %q, not the Arm CCA guest driver %q", strings.TrimSpace(string(name)), TSMProvider)
		return nil, errors.Join(err, entry.Destroy())
	}
	return entry, nil
}

func (collector *Collector) Available() (bool, string) {
	entry, err := collector.open()
	if err != nil {
		return false, err.Error()
	}
	if err := entry.Destroy(); err != nil {
		return false, fmt.Sprintf("remove the TSM report entry: %v", err)
	}
	return true, "Arm CCA guest report interface is available"
}

// Collect requests a CCA attestation token whose realm challenge is the
// binding.
func (collector *Collector) Collect(ctx context.Context, binding [64]byte) ([]byte, [][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	entry, err := collector.open()
	if err != nil {
		return nil, nil, fmt.Errorf("open Arm CCA guest interface: %w", err)
	}
	entry.InBlob = binding[:]
	response, err := entry.Get()
	if err := errors.Join(err, entry.Destroy()); err != nil {
		return nil, nil, fmt.Errorf("collect CCA token: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if provider := strings.TrimSpace(response.Provider); provider != TSMProvider {
		return nil, nil, fmt.Errorf("collect CCA token: the report was produced by %q, not by %q", provider, TSMProvider)
	}
	if len(response.OutBlob) == 0 {
		return nil, nil, errors.New("collect CCA token: the Arm CCA guest driver returned an empty token")
	}
	return response.OutBlob, nil, nil
}
