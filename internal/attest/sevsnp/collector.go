package sevsnp

import (
	"context"
	"fmt"
	"os"

	"github.com/google/go-sev-guest/client"
	"github.com/shore-technologies/teesta/internal/attest"
)

const TEE = "sev-snp"

// guestDevice exists in an SEV-SNP guest once the sev-guest driver is loaded.
// Other TEEs share the configfs report interface, so its presence alone does
// not identify SEV-SNP.
const guestDevice = "/dev/sev-guest"

type QuoteProvider interface {
	GetRawQuote([64]byte) ([]uint8, error)
}

type ProviderFactory func() (QuoteProvider, error)

type Collector struct {
	provider ProviderFactory
	// emulator finds the emulator port of a guest that runs outside a TEE.
	emulator func() (string, bool)
}

func NewCollector() *Collector {
	// The guest interface is opened once: finding it again would leave another
	// report entry behind in configfs.
	var opened QuoteProvider
	return &Collector{
		provider: func() (QuoteProvider, error) {
			if opened != nil {
				return opened, nil
			}
			if _, err := os.Stat(guestDevice); err != nil {
				return nil, fmt.Errorf("the SEV-SNP guest device %s does not exist", guestDevice)
			}
			provider, err := client.GetQuoteProvider()
			if err != nil {
				return nil, err
			}
			opened = provider
			return opened, nil
		},
		emulator: attest.FindEmulatorPort,
	}
}

func NewCollectorWithProvider(provider QuoteProvider) *Collector {
	return &Collector{provider: func() (QuoteProvider, error) { return provider, nil }}
}

func (collector *Collector) TEE() string {
	return TEE
}

func (collector *Collector) emulatorPort() (string, bool) {
	if collector.emulator == nil {
		return "", false
	}
	return collector.emulator()
}

func (collector *Collector) Available() (bool, string) {
	if collector.provider == nil {
		return false, "SEV-SNP quote provider is not configured"
	}
	_, err := collector.provider()
	if err == nil {
		return true, "SEV-SNP guest interface is available"
	}
	if port, found := collector.emulatorPort(); found {
		return true, fmt.Sprintf("no SEV-SNP guest interface; using the emulator port %s, whose reports are signed by a test-only chain", port)
	}
	return false, fmt.Sprintf("no SEV-SNP guest interface is usable: %v", err)
}

func (collector *Collector) Collect(ctx context.Context, binding [64]byte) ([]byte, [][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if collector.provider == nil {
		return nil, nil, fmt.Errorf("SEV-SNP quote provider is not configured")
	}
	provider, err := collector.provider()
	if err != nil {
		if port, found := collector.emulatorPort(); found {
			return attest.CollectFromEmulator(ctx, port, TEE, binding)
		}
		return nil, nil, fmt.Errorf("open SEV-SNP guest interface: %w", err)
	}
	report, err := provider.GetRawQuote(binding)
	if err != nil {
		return nil, nil, fmt.Errorf("collect SEV-SNP report: %w", err)
	}
	return report, nil, nil
}
