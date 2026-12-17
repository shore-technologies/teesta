package attest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const servicesFixture = `{"version":1,"disk":"disk.raw","uki":"guest.efi","services":{
 "svc-tdx":{"evidence":"tdx","imageLink":"measured","measurements":["svc-tdx.MRTD","svc-tdx.RTMR0"],"dependsOn":["Intel","a provider"],"artifact":"disk.raw"},
 "svc-none":{"evidence":"tdx","imageLink":"none","measurements":["svc-none.MRTD"],"dependsOn":["Intel"]},
 "svc-emu":{"evidence":"cca","imageLink":"via-vtpm","measurements":["svc-emu.RIM"],"dependsOn":["a vendor"]}}}`

func readServicesFixture(t *testing.T, contents string) (Services, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), ServicesFilename)
	if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
	return ReadServices(path)
}

func TestReadServices(t *testing.T) {
	services, err := readServicesFixture(t, servicesFixture)
	if err != nil {
		t.Fatal(err)
	}
	if names := strings.Join(services.Names(), ","); names != "svc-emu,svc-none,svc-tdx" {
		t.Fatalf("names = %s", names)
	}
	service, err := services.Select("svc-tdx")
	if err != nil || service.Name != "svc-tdx" || service.Evidence != "tdx" || service.ImageLink != ImageLinkMeasured || len(service.Measurements) != 2 {
		t.Fatalf("service = %#v, %v", service, err)
	}
	if _, err := services.Select("other"); err == nil || !strings.Contains(err.Error(), "its services are: svc-emu, svc-none, svc-tdx") {
		t.Fatalf("unknown service error = %v", err)
	}
	for name, contents := range map[string]string{
		"not JSON":           `services`,
		"other version":      `{"version":2,"services":{"a":{"evidence":"tdx","imageLink":"none"}}}`,
		"no service":         `{"version":1,"services":{}}`,
		"unknown image link": `{"version":1,"services":{"a":{"evidence":"tdx","imageLink":"partly"}}}`,
		"no evidence type":   `{"version":1,"services":{"a":{"imageLink":"none"}}}`,
		"foreign register":   `{"version":1,"services":{"a":{"evidence":"tdx","imageLink":"measured","measurements":["b.MRTD"]}}}`,
		"empty register":     `{"version":1,"services":{"a":{"evidence":"tdx","imageLink":"measured","measurements":["a."]}}}`,
	} {
		if _, err := readServicesFixture(t, contents); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := ReadServices(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing file was read")
	}
}

func TestVerifyServiceComparesTheRegistersOfTheService(t *testing.T) {
	registerTestAppraisers(t)
	services, err := readServicesFixture(t, servicesFixture)
	if err != nil {
		t.Fatal(err)
	}
	evidence, _ := verifyFixture("tdx")
	expected := MeasurementFile{Target: "cvm", Family: "cvm", Measurements: map[string]Measurement{
		"svc-tdx.MRTD":  {Status: "computed", Value: "aabb"},
		"svc-tdx.RTMR0": {Status: "not-computed", Reason: "defined by the provider"},
		"svc-none.MRTD": {Status: "not-computed", Reason: "firmware of the provider"},
		"svc-emu.RIM":   {Status: "not-computed", Reason: "not calculated"},
		"other.PCR4":    {Status: "computed", Value: "ffff"},
	}}
	service, _ := services.Select("svc-tdx")
	verdict := VerifyService(context.Background(), evidence, expected, service, evidence.Nonce, Options{})
	if !verdict.Passed() || verdict.Service != "svc-tdx" || verdict.ImageLink != ImageLinkMeasured || strings.Join(verdict.DependsOn, ",") != "Intel,a provider" {
		t.Fatalf("verdict = %s", verdict.Text())
	}
	// Only the measurements of the service are listed, under their full names.
	if len(verdict.Measurements) != 2 || verdict.Measurements[0].Name != "svc-tdx.MRTD" || verdict.Measurements[0].Status != "match" ||
		verdict.Measurements[1].Name != "svc-tdx.RTMR0" || verdict.Measurements[1].Status != "not-compared" {
		t.Fatalf("measurements = %#v", verdict.Measurements)
	}
	text := verdict.Text()
	for _, want := range []string{"service: svc-tdx (image link: measured)", "depends on: Intel, a provider", "measurement svc-tdx.MRTD: match", "runtime: pass"} {
		if !strings.Contains(text, want) {
			t.Errorf("verdict text does not contain %q:\n%s", want, text)
		}
	}
	data, err := verdict.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["service"] != "svc-tdx" || decoded["imageLink"] != "measured" || len(decoded["dependsOn"].([]any)) != 2 {
		t.Fatalf("verdict JSON = %s", data)
	}

	withReference := VerifyService(context.Background(), evidence, expected, service, evidence.Nonce, Options{References: map[string]string{"svc-tdx.RTMR0": "ccdd"}})
	if !withReference.Passed() || withReference.Measurements[1].Status != "match" {
		t.Fatalf("verdict with a reference = %s", withReference.Text())
	}

	mismatch := expected
	mismatch.Measurements = map[string]Measurement{"svc-tdx.MRTD": {Status: "computed", Value: "0000"}, "svc-tdx.RTMR0": expected.Measurements["svc-tdx.RTMR0"]}
	missing := MeasurementFile{Target: "cvm", Family: "cvm", Measurements: map[string]Measurement{"svc-tdx.MRTD": {Status: "computed", Value: "aabb"}}}
	none, _ := services.Select("svc-none")
	emulated, _ := services.Select("svc-emu")
	ccaEvidence, _ := verifyFixture("cca")
	for name, item := range map[string]struct {
		verdict Verdict
		want    string
	}{
		"no nonce":                       {VerifyService(context.Background(), evidence, expected, service, nil, Options{}), "freshness: fail"},
		"another nonce":                  {VerifyService(context.Background(), evidence, expected, service, []byte(strings.Repeat("x", 32)), Options{}), "freshness: fail"},
		"mismatch":                       {VerifyService(context.Background(), evidence, mismatch, service, evidence.Nonce, Options{}), "svc-tdx.MRTD: mismatch"},
		"measurement not recorded":       {VerifyService(context.Background(), evidence, missing, service, evidence.Nonce, Options{}), "does not record svc-tdx.RTMR0"},
		"reference of another service":   {VerifyService(context.Background(), evidence, expected, service, evidence.Nonce, Options{References: map[string]string{"svc-emu.RIM": "0011"}}), "is not a measurement of service svc-tdx"},
		"reference for a computed value": {VerifyService(context.Background(), evidence, expected, service, evidence.Nonce, Options{References: map[string]string{"svc-tdx.MRTD": "aabb"}}), "may only replace a not-computed measurement"},
		"evidence of another service":    {VerifyService(context.Background(), evidence, expected, emulated, evidence.Nonce, Options{}), "service svc-emu issues cca evidence, got tdx"},
		"service without an image link":  {VerifyService(context.Background(), evidence, expected, none, evidence.Nonce, Options{}), "image-link: fail"},
	} {
		if item.verdict.Passed() || !strings.Contains(item.verdict.Text(), item.want) {
			t.Errorf("%s: verdict:\n%s", name, item.verdict.Text())
		}
	}
	refused := VerifyService(context.Background(), evidence, expected, none, evidence.Nonce, Options{})
	if !strings.Contains(refused.Text(), "teesta attest inspect") || len(refused.Measurements) != 0 {
		t.Errorf("the refusal does not point to the platform appraisal:\n%s", refused.Text())
	}

	// Evidence under a key that the verifier was given is not rooted in
	// hardware, whatever the service says it depends on.
	viaKey := VerifyService(context.Background(), ccaEvidence, expected, emulated, ccaEvidence.Nonce, Options{References: map[string]string{"svc-emu.RIM": "0011"}})
	if !viaKey.Passed() || viaKey.Rooted != RootedEmulation || len(viaKey.DependsOn) != 1 || !strings.Contains(viaKey.DependsOn[0], "test-only") {
		t.Fatalf("verdict under a supplied key = %s", viaKey.Text())
	}
}

func TestVerdictsOfTargetsNameTheVendor(t *testing.T) {
	registerTestAppraisers(t)
	evidence, expected := verifyFixture("tdx")
	verdict := Verify(context.Background(), evidence, expected, evidence.Nonce, Options{})
	if !verdict.Passed() || strings.Join(verdict.DependsOn, ",") != "Intel" || verdict.Service != "" {
		t.Fatalf("verdict = %s", verdict.Text())
	}
	inspected := Inspect(context.Background(), evidence, nil, Options{})
	if strings.Join(inspected.DependsOn, ",") != "Intel" {
		t.Fatalf("inspect depends on %v", inspected.DependsOn)
	}
}
