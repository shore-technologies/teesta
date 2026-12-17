package attest

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Values of Claims.Rooted and Verdict.Rooted.
const (
	RootedHardware  = "hardware"
	RootedEmulation = "emulation"
	RootedUnsigned  = "unsigned"
)

type Collector interface {
	TEE() string
	Available() (bool, string)
	Collect(ctx context.Context, binding [64]byte) (report []byte, endorsements [][]byte, err error)
}

type Appraiser interface {
	TEE() string
	// Registers names the measurements that evidence of this TEE reports, as
	// they are named in measurements.json. Other entries of that file, such as
	// file digests, are not part of the evidence and are never compared.
	Registers() []string
	Appraise(ctx context.Context, evidence Evidence, options Options) (Claims, error)
}

type Options struct {
	// ToolsDir holds the collateral cache, under attestation/.
	ToolsDir string
	// CollateralDir, when set, is the only source of vendor collateral.
	CollateralDir string
	// EmulationRoot is the PEM bundle of a test-only chain or, for a TEE
	// without a pinned vendor root, the platform public key that the caller
	// supplies. When set, evidence is appraised against it alone and is never
	// rooted in hardware.
	EmulationRoot []byte
	// References supplies values for measurements recorded as not computed.
	References map[string]string
	// AllowUnsigned accepts evidence that an emulator issued without a
	// signature that can be verified. Such evidence is rooted in nothing: its
	// verdict says so, and only its format and measurements are checked.
	AllowUnsigned bool
	// Hardware, when set, names the TEE whose report evidence of a composite
	// type must contain: sev-snp or tdx inside virtual TPM evidence.
	Hardware string
	// KeyHash, when set, must equal the key hash bound into the report.
	KeyHash         []byte
	MinimumTCB      string
	AllowDebug      bool
	CheckRevocation bool
	Now             time.Time
}

type Claims struct {
	Measurements map[string]string
	Debug        bool
	TCB          map[string]string
	Chain        []CertificateInfo
	Rooted       string
	KeyType      string
	Links        []Link
}

type CertificateInfo struct {
	Subject     string `json:"subject"`
	Fingerprint string `json:"sha256"`
	NotBefore   string `json:"notBefore,omitempty"`
	NotAfter    string `json:"notAfter,omitempty"`
}

var registry = struct {
	sync.RWMutex
	collectors map[string]Collector
	appraisers map[string]Appraiser
}{
	collectors: make(map[string]Collector),
	appraisers: make(map[string]Appraiser),
}

func RegisterCollector(collector Collector) error {
	if collector == nil || collector.TEE() == "" {
		return errors.New("collector and TEE name are required")
	}
	registry.Lock()
	defer registry.Unlock()
	if _, exists := registry.collectors[collector.TEE()]; exists {
		return fmt.Errorf("collector for %q is already registered", collector.TEE())
	}
	registry.collectors[collector.TEE()] = collector
	return nil
}

func RegisterAppraiser(appraiser Appraiser) error {
	if appraiser == nil || appraiser.TEE() == "" {
		return errors.New("appraiser and TEE name are required")
	}
	registry.Lock()
	defer registry.Unlock()
	if _, exists := registry.appraisers[appraiser.TEE()]; exists {
		return fmt.Errorf("appraiser for %q is already registered", appraiser.TEE())
	}
	registry.appraisers[appraiser.TEE()] = appraiser
	return nil
}

func CollectorFor(tee string) (Collector, bool) {
	registry.RLock()
	defer registry.RUnlock()
	collector, exists := registry.collectors[tee]
	return collector, exists
}

func AppraiserFor(tee string) (Appraiser, bool) {
	registry.RLock()
	defer registry.RUnlock()
	appraiser, exists := registry.appraisers[tee]
	return appraiser, exists
}

// Collectors returns the registered collectors in the order of their TEE names.
func Collectors() []Collector {
	registry.RLock()
	defer registry.RUnlock()
	names := make([]string, 0, len(registry.collectors))
	for name := range registry.collectors {
		names = append(names, name)
	}
	sort.Strings(names)
	collectors := make([]Collector, 0, len(names))
	for _, name := range names {
		collectors = append(collectors, registry.collectors[name])
	}
	return collectors
}

// AvailableCollector returns the first collector whose TEE interface is
// usable, or an error that says why each one is not.
func AvailableCollector() (Collector, error) {
	var reasons []string
	for _, collector := range Collectors() {
		available, detail := collector.Available()
		if available {
			return collector, nil
		}
		reasons = append(reasons, fmt.Sprintf("%s: %s", collector.TEE(), detail))
	}
	if len(reasons) == 0 {
		return nil, errors.New("no TEE evidence collector is registered")
	}
	message := "no TEE interface is usable:"
	for _, reason := range reasons {
		message += "\n- " + reason
	}
	return nil, errors.New(message)
}

// SelectCollector returns the collector of the named TEE when its interface
// is usable, or, without a name, the first collector whose interface is.
func SelectCollector(tee string) (Collector, error) {
	if tee == "" {
		return AvailableCollector()
	}
	collector, exists := CollectorFor(tee)
	if !exists {
		return nil, fmt.Errorf("this tool collects no %q evidence", tee)
	}
	if available, detail := collector.Available(); !available {
		return nil, fmt.Errorf("no %s interface is usable: %s", tee, detail)
	}
	return collector, nil
}

// TEEForFamily maps a target family to the TEE whose evidence its images
// produce. The second result is false for families without runtime evidence.
func TEEForFamily(family string) (string, bool) {
	tee, exists := map[string]string{
		"sev":   "sev-snp",
		"tdx":   "tdx",
		"nitro": "nitro",
		"cca":   "cca",
	}[family]
	return tee, exists
}
