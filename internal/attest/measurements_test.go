package attest

import (
	"strings"
	"testing"
)

func TestCompareMeasurementsCoversComputedAndNotComputed(t *testing.T) {
	expected := map[string]Measurement{
		"A": {Status: "computed", Value: "aabb"},
		"B": {Status: "not-computed", Reason: "provider defined"},
	}
	registers := []string{"A", "B"}
	results, err := CompareMeasurements(expected, map[string]string{"A": "AABB", "B": "ccdd"}, nil, registers)
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Name != "A" || results[0].Status != "match" || results[1].Name != "B" || results[1].Status != "not-compared" {
		t.Fatalf("unexpected comparisons: %#v", results)
	}
	results, err = CompareMeasurements(expected, map[string]string{"A": "aabb", "B": "ccdd"}, map[string]string{"B": "ccdd"}, registers)
	if err != nil {
		t.Fatal(err)
	}
	if results[1].Status != "match" {
		t.Fatalf("reference comparison = %#v", results[1])
	}
}

func TestCompareMeasurementsRejectsInvalidReferencesAndValues(t *testing.T) {
	expected := map[string]Measurement{
		"computed":   {Status: "computed", Value: "aabb"},
		"uncomputed": {Status: "not-computed", Reason: "unknown"},
	}
	for name, references := range map[string]map[string]string{
		"unknown":       {"other": "aabb"},
		"computed":      {"computed": "aabb"},
		"malformed":     {"uncomputed": "xyz"},
		"no comparable": {},
	} {
		t.Run(name, func(t *testing.T) {
			measurements := expected
			if name == "no comparable" {
				measurements = map[string]Measurement{"only": {Status: "not-computed"}}
			}
			_, err := CompareMeasurements(measurements, map[string]string{"computed": "aabb"}, references, []string{"computed", "uncomputed", "only"})
			if err == nil {
				t.Fatal("expected comparison error")
			}
		})
	}
	results, err := CompareMeasurements(expected, map[string]string{"computed": "ccdd"}, nil, []string{"computed", "uncomputed"})
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Status != "mismatch" {
		t.Fatalf("mismatch result = %#v", results[0])
	}
	if _, err := CompareMeasurements(map[string]Measurement{"A": {Status: "computed", Value: "zzzz"}}, nil, nil, []string{"A"}); err == nil || !strings.Contains(err.Error(), "not hexadecimal") {
		t.Fatalf("malformed expected measurement error = %v", err)
	}
}

func TestCompareMeasurementsComparesRegistersOnly(t *testing.T) {
	expected := map[string]Measurement{
		"LAUNCH_DIGEST": {Status: "computed", Value: "aabb"},
		"kernel_sha256": {Status: "computed", Value: "1122"},
		"note":          {Status: "not-computed", Reason: "informational"},
	}
	registers := []string{"LAUNCH_DIGEST"}
	results, err := CompareMeasurements(expected, map[string]string{"LAUNCH_DIGEST": "aabb"}, nil, registers)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 || results[0].Status != "match" || results[1].Name != "kernel_sha256" || results[1].Status != "not-compared" || results[1].Reported != "" || results[2].Status != "not-compared" {
		t.Fatalf("results = %#v", results)
	}
	// A register that the evidence does not report is a failed comparison, not a skipped one.
	results, err = CompareMeasurements(expected, map[string]string{}, nil, registers)
	if err != nil || results[0].Status != "missing" {
		t.Fatalf("unreported register: %#v, %v", results, err)
	}
	// A file digest cannot be compared, with or without a reference.
	if _, err := CompareMeasurements(expected, map[string]string{"LAUNCH_DIGEST": "aabb"}, map[string]string{"note": "00"}, registers); err == nil || !strings.Contains(err.Error(), "not a value that the evidence reports") {
		t.Fatalf("reference for a non-register: %v", err)
	}
	// Without any register nothing is compared, which is an error.
	if _, err := CompareMeasurements(expected, map[string]string{"kernel_sha256": "1122"}, nil, nil); err == nil || !strings.Contains(err.Error(), "no measurements were compared") {
		t.Fatalf("comparison without registers: %v", err)
	}
}
