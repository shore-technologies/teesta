package tdx

import (
	"context"
	"crypto/x509"
)

// NewAppraiserWithRoots returns an appraiser that takes the certificates of
// the bundle for the pinned vendor root.
func NewAppraiserWithRoots(bundle []byte) *Appraiser {
	return &Appraiser{roots: func() (*x509.CertPool, error) { return emulationRoots(bundle) }}
}

// NewCollectorForTest returns a collector whose guest check, report
// interface and emulator port are the given functions.
func NewCollectorForTest(provider ProviderFactory, guest func() error, emulator func() (string, bool),
	emulated func(ctx context.Context, port, tee string, binding [64]byte) ([]byte, [][]byte, error)) *Collector {
	return &Collector{provider: provider, guest: guest, emulator: emulator, emulated: emulated}
}

// GuestDevice is the device node that marks a TDX guest.
const GuestDevice = guestDevice
