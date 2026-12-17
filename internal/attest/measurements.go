package attest

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type MeasurementFile struct {
	Target       string                 `json:"target"`
	Family       string                 `json:"family"`
	Measurements map[string]Measurement `json:"measurements"`
}

type Measurement struct {
	Status    string `json:"status"`
	Algorithm string `json:"algorithm,omitempty"`
	Value     string `json:"value,omitempty"`
	Method    string `json:"method,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type MeasurementResult struct {
	Name     string `json:"name"`
	Expected string `json:"expected,omitempty"`
	Reported string `json:"reported,omitempty"`
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
}

func ReadMeasurements(path string) (MeasurementFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return MeasurementFile{}, fmt.Errorf("read measurements: %w", err)
	}
	var measurements MeasurementFile
	if err := json.Unmarshal(data, &measurements); err != nil {
		return MeasurementFile{}, fmt.Errorf("decode measurements: %w", err)
	}
	if len(measurements.Measurements) == 0 {
		return MeasurementFile{}, fmt.Errorf("measurements contain no entries")
	}
	return measurements, nil
}

// CompareMeasurements compares what evidence reports with the expected
// measurements of a build. Only registers, the values that evidence of the
// TEE reports, are compared: a computed register must be reported and equal,
// a register that was not computed is compared only with a reference, and an
// entry that is not a register is listed as not compared. It is an error when
// nothing was compared.
func CompareMeasurements(expected map[string]Measurement, reported, references map[string]string, registers []string) ([]MeasurementResult, error) {
	isRegister := make(map[string]bool, len(registers))
	for _, name := range registers {
		isRegister[name] = true
	}
	referenceNames := make([]string, 0, len(references))
	for name := range references {
		referenceNames = append(referenceNames, name)
	}
	sort.Strings(referenceNames)
	for _, name := range referenceNames {
		reference := references[name]
		measurement, exists := expected[name]
		if !exists {
			return nil, fmt.Errorf("reference %q is not declared in measurements.json", name)
		}
		if measurement.Status != "not-computed" {
			return nil, fmt.Errorf("reference %q may only replace a not-computed measurement", name)
		}
		if !isRegister[name] {
			return nil, fmt.Errorf("reference %q is not a value that the evidence reports", name)
		}
		if err := validateHexMeasurement(reference); err != nil {
			return nil, fmt.Errorf("reference %q: %w", name, err)
		}
	}
	results := make([]MeasurementResult, 0, len(expected))
	compared := 0
	names := make([]string, 0, len(expected))
	for name := range expected {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		measurement := expected[name]
		if !isRegister[name] {
			if measurement.Status != "computed" && measurement.Status != "not-computed" {
				return nil, fmt.Errorf("measurement %q has unsupported status %q", name, measurement.Status)
			}
			results = append(results, MeasurementResult{Name: name, Expected: strings.ToLower(measurement.Value), Status: "not-compared", Detail: "not a value that the evidence reports"})
			continue
		}
		switch measurement.Status {
		case "computed":
			if err := validateHexMeasurement(measurement.Value); err != nil {
				return nil, fmt.Errorf("computed measurement %q: %w", name, err)
			}
			reportedValue := strings.ToLower(reported[name])
			result := MeasurementResult{Name: name, Expected: strings.ToLower(measurement.Value), Reported: reportedValue}
			if reportedValue == "" {
				result.Status = "missing"
				result.Detail = "evidence does not report this measurement"
			} else if err := validateHexMeasurement(reportedValue); err != nil {
				result.Status = "invalid"
				result.Detail = err.Error()
			} else if result.Expected == reportedValue {
				result.Status = "match"
			} else {
				result.Status = "mismatch"
			}
			results = append(results, result)
			compared++
		case "not-computed":
			if reference, exists := references[name]; exists {
				reportedValue := strings.ToLower(reported[name])
				result := MeasurementResult{Name: name, Expected: strings.ToLower(reference), Reported: reportedValue}
				if reportedValue == "" {
					result.Status = "missing"
					result.Detail = "evidence does not report this measurement"
				} else if strings.EqualFold(reference, reportedValue) {
					result.Status = "match"
				} else {
					result.Status = "mismatch"
				}
				results = append(results, result)
				compared++
			} else {
				results = append(results, MeasurementResult{Name: name, Status: "not-compared", Detail: measurement.Reason})
			}
		default:
			return nil, fmt.Errorf("measurement %q has unsupported status %q", name, measurement.Status)
		}
	}
	if compared == 0 {
		return results, fmt.Errorf("no measurements were compared")
	}
	return results, nil
}

func validateHexMeasurement(value string) error {
	if value == "" || len(value)%2 != 0 {
		return fmt.Errorf("value must be a non-empty even-length hexadecimal string")
	}
	if _, err := hex.DecodeString(value); err != nil {
		return fmt.Errorf("value is not hexadecimal")
	}
	return nil
}
