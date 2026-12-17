package attest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// ServicesFilename is the artifact that lists the service profiles of an
// output.
const ServicesFilename = "services.json"

// Values of Service.ImageLink.
const (
	// ImageLinkMeasured: the evidence of the service reports registers that
	// the image defines.
	ImageLinkMeasured = "measured"
	// ImageLinkViaVTPM: the registers are those of a virtual TPM whose key the
	// hardware report binds.
	ImageLinkViaVTPM = "via-vtpm"
	// ImageLinkNone: the evidence of the service describes the firmware of the
	// provider only.
	ImageLinkNone = "none"
)

// Service is one profile of services.json: a way to run the image, the
// evidence that it issues and the measurements that tie the image to it.
type Service struct {
	Name         string   `json:"-"`
	Evidence     string   `json:"evidence"`
	ImageLink    string   `json:"imageLink"`
	Measurements []string `json:"measurements"`
	DependsOn    []string `json:"dependsOn"`
	// Hardware names the TEE whose report the evidence of the service
	// contains, for evidence types that exist for more than one TEE.
	Hardware string `json:"hardware,omitempty"`
}

// Services is the part of services.json that verification reads.
type Services struct {
	Version  int                `json:"version"`
	Services map[string]Service `json:"services"`
}

// ReadServices reads services.json. Call it for trust decisions only on an
// output whose checksums have been verified.
func ReadServices(path string) (Services, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Services{}, fmt.Errorf("read services: %w", err)
	}
	var services Services
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&services); err != nil {
		return Services{}, fmt.Errorf("decode %s: %w", ServicesFilename, err)
	}
	if services.Version != 1 {
		return Services{}, fmt.Errorf("%s has unsupported version %d", ServicesFilename, services.Version)
	}
	if len(services.Services) == 0 {
		return Services{}, fmt.Errorf("%s lists no service", ServicesFilename)
	}
	for name, service := range services.Services {
		switch service.ImageLink {
		case ImageLinkMeasured, ImageLinkViaVTPM, ImageLinkNone:
		default:
			return Services{}, fmt.Errorf("service %s of %s has an unknown image link %q", name, ServicesFilename, service.ImageLink)
		}
		if service.Evidence == "" {
			return Services{}, fmt.Errorf("service %s of %s names no evidence type", name, ServicesFilename)
		}
		for _, measurement := range service.Measurements {
			if !strings.HasPrefix(measurement, name+".") || len(measurement) == len(name)+1 {
				return Services{}, fmt.Errorf("measurement %q of service %s is not named %s.<register>", measurement, name, name)
			}
		}
		service.Name = name
		services.Services[name] = service
	}
	return services, nil
}

// Names returns the names of the services in order.
func (services Services) Names() []string {
	names := make([]string, 0, len(services.Services))
	for name := range services.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Select returns the profile of a service.
func (services Services) Select(name string) (Service, error) {
	service, exists := services.Services[name]
	if !exists {
		return Service{}, fmt.Errorf("the output has no service %q; its services are: %s", name, strings.Join(services.Names(), ", "))
	}
	return service, nil
}

// VerifyService appraises evidence of one service of an output and compares
// the registers that the service reports with the measurements that the build
// recorded for that service. A service without an image link cannot pass: its
// evidence can be appraised at platform level only.
func VerifyService(ctx context.Context, evidence Evidence, expected MeasurementFile, service Service, nonce []byte, options Options) Verdict {
	verdict := newVerdict(ScopeImage, expected.Target, evidence)
	verdict.Service = service.Name
	verdict.ImageLink = service.ImageLink
	verdict.serviceDependsOn = service.DependsOn
	if nonce == nil {
		verdict.add("freshness", StatusFail, "a nonce is required to verify evidence")
		return verdict
	}
	if evidence.TEE != service.Evidence {
		verdict.add("evidence-format", StatusFail, fmt.Sprintf("service %s issues %s evidence, got %s", service.Name, service.Evidence, evidence.TEE))
		return verdict
	}
	if service.ImageLink == ImageLinkNone {
		verdict.add("image-link", StatusFail, fmt.Sprintf(
			"the %s evidence of service %s describes the firmware of the provider, not this image; appraise the platform with `teesta attest inspect`",
			service.Evidence, service.Name))
		return verdict
	}
	// The measurements of the service under the names of its registers.
	prefix := service.Name + "."
	registers := make([]string, 0, len(service.Measurements))
	measurements := make(map[string]Measurement, len(service.Measurements))
	for _, name := range service.Measurements {
		measurement, exists := expected.Measurements[name]
		if !exists {
			verdict.add("measurements", StatusFail, fmt.Sprintf("measurements.json does not record %s", name))
			return verdict
		}
		register := strings.TrimPrefix(name, prefix)
		registers = append(registers, register)
		measurements[register] = measurement
	}
	references := make(map[string]string, len(options.References))
	for name, value := range options.References {
		if !strings.HasPrefix(name, prefix) {
			verdict.add("measurements", StatusFail, fmt.Sprintf("reference %q is not a measurement of service %s", name, service.Name))
			return verdict
		}
		references[strings.TrimPrefix(name, prefix)] = value
	}
	options.Hardware = service.Hardware
	claims, passed := verdict.appraise(ctx, evidence, nonce, options)
	if !passed {
		return verdict
	}
	verdict.compare(measurements, claims.Measurements, references, registers, prefix)
	return verdict
}

// compare records the comparison of the measurements and passes the verdict
// when at least one was compared and all compared ones match. The prefix is
// put in front of every name in the results and messages.
func (verdict *Verdict) compare(expected map[string]Measurement, reported, references map[string]string, registers []string, prefix string) {
	measurements, err := CompareMeasurements(expected, reported, references, registers)
	for index := range measurements {
		measurements[index].Name = prefix + measurements[index].Name
	}
	verdict.Measurements = measurements
	if verdict.Measurements == nil {
		verdict.Measurements = []MeasurementResult{}
	}
	if err != nil {
		verdict.add("measurements", StatusFail, err.Error())
		return
	}
	compared := 0
	for _, measurement := range measurements {
		switch measurement.Status {
		case "match":
			compared++
		case "not-compared":
		default:
			verdict.add("measurements", StatusFail, fmt.Sprintf("%s: %s", measurement.Name, measurement.Status))
			return
		}
	}
	verdict.add("measurements", StatusPass, fmt.Sprintf("%d of %d measurements compared, all match", compared, len(measurements)))
	verdict.Result = StatusPass
}

// vendors names who signs the hardware evidence of a TEE.
var vendors = map[string]string{
	"sev-snp":  "AMD",
	"tdx":      "Intel",
	"nitro":    "AWS Nitro",
	"nitrotpm": "AWS Nitro",
	"cca":      "Arm platform owner",
	// The hardware vendor of virtual TPM evidence depends on its report; a
	// verdict outside a service profile names the paravisor it runs through.
	"azure-vtpm": "Microsoft paravisor",
}

// dependsOn says what a verdict rests on: an emulator or a key that the
// caller supplied, the parties of a service, or the vendor of the TEE.
func dependsOn(rooted, tee string, service []string) []string {
	switch rooted {
	case RootedEmulation:
		return []string{"a test-only chain or key that the verifier was given"}
	case RootedHardware:
		if len(service) != 0 {
			return append([]string(nil), service...)
		}
		if vendor, exists := vendors[tee]; exists {
			return []string{vendor}
		}
	}
	return nil
}
