package azurevtpm

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/kds"
	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/azurevtpm/azurevtpmtest"
	"github.com/shore-technologies/teesta/internal/attest/nitrotpm"
	"github.com/shore-technologies/teesta/internal/attest/nitrotpm/nitrotpmtest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp"
)

// settled checks that the collector sent nothing but well-formed commands
// that read, and left no device open.
func settled(t *testing.T, tpm *azurevtpmtest.TPM) {
	t.Helper()
	if violations := tpm.Violations(); len(violations) != 0 {
		t.Fatalf("violations: %s", strings.Join(violations, "; "))
	}
	if writes := tpm.Writes(); len(writes) != 0 {
		t.Fatalf("the collector sent commands that do not read: %#x", writes)
	}
	for _, device := range []string{azurevtpmtest.ResourceManagerDevice, azurevtpmtest.DirectDevice} {
		if _, open := tpm.Opened(device); open != 0 {
			t.Fatalf("%s is still open", device)
		}
	}
}

func codes(commands []azurevtpmtest.Command) []uint32 {
	list := make([]uint32, 0, len(commands))
	for _, command := range commands {
		list = append(list, command.Code)
	}
	return list
}

func TestCollectorAvailability(t *testing.T) {
	fixture := azurevtpmtest.New(t, azurevtpmtest.Options{})
	probe := []uint32{azurevtpmtest.GetCapability, azurevtpmtest.GetCapability, azurevtpmtest.NVReadPublic, azurevtpmtest.NVRead}

	available, detail := NewCollectorWith(fixture.TPM.Open, nil).Available()
	if !available || detail != "the virtual TPM of an Azure confidential VM is available at /dev/tpmrm0" {
		t.Fatalf("available = %t, %s", available, detail)
	}
	// Four commands that read, and no quote: the key is not used.
	if !reflect.DeepEqual(codes(fixture.TPM.Commands()), probe) {
		t.Fatalf("commands = %#x", codes(fixture.TPM.Commands()))
	}
	settled(t, fixture.TPM)

	// A machine without a resource manager device.
	direct := azurevtpmtest.NewTPM(fixture.TPM.Index, fixture.Key, fixture.Values)
	direct.Unavailable = map[string]error{azurevtpmtest.ResourceManagerDevice: fs.ErrNotExist}
	if available, detail := NewCollectorWith(direct.Open, nil).Available(); !available || !strings.HasSuffix(detail, "/dev/tpm0") {
		t.Fatalf("available = %t, %s", available, detail)
	}
	settled(t, direct)

	other := append([]byte("NOPE"), fixture.TPM.Index[4:]...)
	for name, test := range map[string]struct {
		tpm      *azurevtpmtest.TPM
		want     string
		commands []uint32
	}{
		"no TPM": {&azurevtpmtest.TPM{Unavailable: map[string]error{azurevtpmtest.ResourceManagerDevice: fs.ErrNotExist, azurevtpmtest.DirectDevice: fs.ErrNotExist}},
			"no virtual TPM of an Azure confidential VM: the machine has no TPM device (/dev/tpmrm0, /dev/tpm0)", nil},
		"no permission": {&azurevtpmtest.TPM{Unavailable: map[string]error{azurevtpmtest.ResourceManagerDevice: fs.ErrPermission}},
			"open /dev/tpmrm0: permission denied", nil},
		"a TPM without the index": {azurevtpmtest.NewTPM(nil, fixture.Key, fixture.Values),
			"/dev/tpmrm0 is not the virtual TPM of an Azure confidential VM: the TPM has no NV index 0x01400001", probe[:1]},
		"a TPM without the key": {azurevtpmtest.NewTPM(fixture.TPM.Index, nil, fixture.Values),
			"the TPM has no key at 0x81000003", probe[:2]},
		"an index of another owner": {&azurevtpmtest.TPM{Index: fixture.TPM.Index, Key: fixture.Key, IndexAttributes: 0x20040004},
			"NV index 0x01400001 is not read with the owner authorization", probe[:3]},
		"a small index": {azurevtpmtest.NewTPM(fixture.TPM.Index[:1235], fixture.Key, fixture.Values),
			"NV index 0x01400001 has 1235 bytes", probe[:3]},
		"a large index": {azurevtpmtest.NewTPM(make([]byte, maxHCLReportSize+1), fixture.Key, fixture.Values),
			"NV index 0x01400001 has 8193 bytes", probe[:3]},
		"an index with other content": {azurevtpmtest.NewTPM(other, fixture.Key, fixture.Values),
			`NV index 0x01400001 does not begin with the signature "HCLA"`, probe},
		"an empty index": {azurevtpmtest.NewTPM(make([]byte, 2048), fixture.Key, fixture.Values),
			`does not begin with the signature "HCLA"`, probe},
	} {
		available, detail := NewCollectorWith(test.tpm.Open, nil).Available()
		if available || !strings.Contains(detail, test.want) {
			t.Fatalf("%s: available = %t, %s", name, available, detail)
		}
		if !reflect.DeepEqual(codes(test.tpm.Commands()), test.commands) && len(test.commands)+len(test.tpm.Commands()) != 0 {
			t.Fatalf("%s: commands = %#x, want %#x", name, codes(test.tpm.Commands()), test.commands)
		}
		settled(t, test.tpm)
		// A collection on such a machine sends no more than the probe.
		before := len(test.tpm.Commands())
		if _, _, err := NewCollectorWith(test.tpm.Open, fixture.IMDS).Collect(context.Background(), [64]byte{}); err == nil {
			t.Fatalf("%s: a collection succeeded", name)
		} else if len(test.commands) != 0 && (!errors.Is(err, errNotAzure) || !strings.Contains(err.Error(), test.want[strings.LastIndex(test.want, ": ")+1:])) {
			t.Fatalf("%s: collection error = %v", name, err)
		}
		if sent := test.tpm.Commands()[before:]; !reflect.DeepEqual(codes(sent), test.commands) && len(test.commands)+len(sent) != 0 {
			t.Fatalf("%s: commands of the collection = %#x", name, codes(sent))
		}
		settled(t, test.tpm)
	}
	if len(fixture.IMDS.Requests()) != 0 {
		t.Fatalf("the metadata service was asked on a machine that is not an Azure confidential VM: %v", fixture.IMDS.Requests())
	}

	// A NitroTPM, and the collector of the NitroTPM on an Azure machine.
	nitro := &nitrotpmtest.TPM{}
	available, detail = NewCollectorWith(nitro.Open, nil).Available()
	if available || !strings.Contains(detail, "the TPM has no NV index 0x01400001") {
		t.Fatalf("NitroTPM: available = %t, %s", available, detail)
	}
	if violations := nitro.Violations(); len(violations) != 0 || len(nitro.Created()) != 0 || nitro.Count(nitrotpmtest.GetCapability) != 1 || len(nitro.Commands()) != 1 {
		t.Fatalf("NitroTPM: violations %v, %d commands", violations, len(nitro.Commands()))
	}
	before := len(fixture.TPM.Commands())
	if available, detail := nitrotpm.NewCollectorWithTransport(fixture.TPM.Open).Available(); available {
		t.Fatalf("the NitroTPM collector is available on an Azure machine: %s", detail)
	}
	for _, command := range fixture.TPM.Commands()[before:] {
		if command.Code != azurevtpmtest.GetCapability {
			t.Fatalf("the NitroTPM collector sent command %#x to the virtual TPM", command.Code)
		}
	}

	// A device that is not a TPM 2.0, and one that fails.
	for name, test := range map[string]struct {
		tpm  *azurevtpmtest.TPM
		want string
	}{
		"not a TPM 2.0": {&azurevtpmtest.TPM{Mangle: func(code uint32, response []byte) []byte {
			return []byte{0x00, 0xc4, 0, 0, 0, 10, 0, 0, 0, 0x1e}
		}}, "is not a usable TPM 2.0: TPM2_GetCapability: the device did not answer as a TPM 2.0"},
		"a device error": {&azurevtpmtest.TPM{Fail: map[uint32]azurevtpmtest.Failure{azurevtpmtest.GetCapability: {Err: errors.New("input/output error")}}},
			"is not a usable TPM 2.0: send TPM2_GetCapability: input/output error"},
		"a refused command": {&azurevtpmtest.TPM{Index: fixture.TPM.Index, Key: fixture.Key, Fail: map[uint32]azurevtpmtest.Failure{azurevtpmtest.NVReadPublic: {Code: azurevtpmtest.RCFailure}}},
			"is not a usable TPM 2.0: TPM2_NV_ReadPublic failed with response code 0x101"},
	} {
		if available, detail := NewCollectorWith(test.tpm.Open, nil).Available(); available || !strings.Contains(detail, test.want) {
			t.Fatalf("%s: available = %t, %s", name, available, detail)
		}
		if _, open := test.tpm.Opened(azurevtpmtest.ResourceManagerDevice); open != 0 {
			t.Fatalf("%s: the device is still open", name)
		}
	}
	if available, detail := NewCollectorWith(nil, nil).Available(); available || !strings.Contains(detail, "TPM device is not configured") {
		t.Fatalf("no opener: available = %t, %s", available, detail)
	}
}

func TestCollect(t *testing.T) {
	for _, hardware := range bothKinds {
		t.Run(hardware, func(t *testing.T) {
			fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
			request := attest.Request{Nonce: bytes.Repeat([]byte{0x31}, 32), KeyHash: bytes.Repeat([]byte{0x32}, 32), UserData: []byte("collected")}
			binding := azurevtpmtest.Binding(request)
			report, endorsements, err := NewCollectorWith(fixture.TPM.Open, fixture.IMDS).Collect(context.Background(), binding)
			if err != nil {
				t.Fatal(err)
			}
			settled(t, fixture.TPM)
			if violations := fixture.IMDS.Violations(); len(violations) != 0 {
				t.Fatalf("metadata service: %v", violations)
			}
			if len(endorsements) != 1 || !bytes.Equal(endorsements[0], fixture.Endorsement) {
				t.Fatalf("%d endorsements", len(endorsements))
			}
			parts := azurevtpmtest.Decode(t, report)
			if parts.Version != 1 || !bytes.Equal(parts.HCLReport, fixture.Report) || !reflect.DeepEqual(parts.PCRs, fixture.Values) {
				t.Fatalf("the evidence does not hold the report without padding and the PCRs of the machine")
			}
			evidence := attest.Evidence{Version: attest.EvidenceVersion, TEE: TEE, Nonce: request.Nonce, KeyHash: request.KeyHash, UserData: request.UserData, Report: report, Endorsements: endorsements}
			claims, err := appraise(evidence, attest.Options{EmulationRoot: fixture.Root, Hardware: hardware})
			requirePass(t, fixture, claims, err)
			// The evidence answers this request alone.
			if _, err := appraise(fixture.Assemble(t, fixture.Request, parts), attest.Options{EmulationRoot: fixture.Root}); err == nil {
				t.Fatal("the collected evidence passed for another request")
			}

			// The commands, byte for byte: the probe, the buffer size, the
			// index in chunks, the quote and the PCRs.
			qualifying := sha256.Sum256(binding[:])
			sent := fixture.TPM.Commands()
			expected := []string{
				"8001" + "00000016" + "0000017a" + "00000001" + "01400001" + "00000001",
				"8001" + "00000016" + "0000017a" + "00000001" + "81000003" + "00000001",
				"8001" + "0000000e" + "00000169" + "01400001",
				"8002" + "00000023" + "0000014e" + "40000001" + "01400001" + "00000009" + "40000009" + "0000" + "00" + "0000" + "0020" + "0000",
				"8001" + "00000016" + "0000017a" + "00000006" + "0000012c" + "00000001",
				"8002" + "00000023" + "0000014e" + "40000001" + "01400001" + "00000009" + "40000009" + "0000" + "00" + "0000" + "0400" + "0000",
				"8002" + "00000023" + "0000014e" + "40000001" + "01400001" + "00000009" + "40000009" + "0000" + "00" + "0000" + "0400" + "0400",
				"8002" + "00000023" + "0000014e" + "40000001" + "01400001" + "00000009" + "40000009" + "0000" + "00" + "0000" + "0228" + "0800",
				"8002" + "00000049" + "00000158" + "81000003" + "00000009" + "40000009" + "0000" + "00" + "0000" + "0020" + hex.EncodeToString(qualifying[:]) + "0010" + "00000001" + "000b" + "03" + "ffffff",
				"8001" + "00000014" + "0000017e" + "00000001" + "000b" + "03" + "ffffff",
				"8001" + "00000014" + "0000017e" + "00000001" + "000b" + "03" + "00ffff",
				"8001" + "00000014" + "0000017e" + "00000001" + "000b" + "03" + "0000ff",
			}
			if len(sent) != len(expected) {
				t.Fatalf("%d commands, want %d: %#x", len(sent), len(expected), codes(sent))
			}
			for index, command := range sent {
				if hex.EncodeToString(command.Raw) != expected[index] || command.Device != azurevtpmtest.ResourceManagerDevice {
					t.Fatalf("command %d = %x on %s, want %s", index, command.Raw, command.Device, expected[index])
				}
			}

			// The requests to the metadata service.
			requests := fixture.IMDS.Requests()
			if len(requests) != 1 || requests[0].Header.Get("Metadata") != "true" {
				t.Fatalf("requests = %#v", requests)
			}
			if hardware == HardwareTDX {
				want := `{"report":"` + base64.RawURLEncoding.EncodeToString(fixture.HardwareReport) + `"}`
				if requests[0].Method != http.MethodPost || requests[0].URL != "http://169.254.169.254/acc/tdquote" || string(requests[0].Body) != want ||
					requests[0].Header.Get("Content-Type") != "application/json" {
					t.Fatalf("request = %s %s %s", requests[0].Method, requests[0].URL, requests[0].Body)
				}
			} else if requests[0].Method != http.MethodGet || requests[0].URL != "http://169.254.169.254/metadata/THIM/amd/certification" || len(requests[0].Body) != 0 {
				t.Fatalf("request = %s %s %s", requests[0].Method, requests[0].URL, requests[0].Body)
			}
		})
	}
}

func TestCollectFromOtherTPMs(t *testing.T) {
	fixture := azurevtpmtest.New(t, azurevtpmtest.Options{})
	binding := azurevtpmtest.Binding(fixture.Request)
	collect := func(tpm *azurevtpmtest.TPM) ([]byte, error) {
		report, _, err := NewCollectorWith(tpm.Open, fixture.IMDS).Collect(context.Background(), binding)
		return report, err
	}
	passes := func(name string, report []byte) {
		t.Helper()
		evidence := fixture.Evidence
		evidence.Report = report
		claims, err := appraise(evidence, attest.Options{EmulationRoot: fixture.Root})
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, describe(claims))
		}
	}
	machine := func() *azurevtpmtest.TPM {
		return azurevtpmtest.NewTPM(fixture.TPM.Index, fixture.Key, fixture.Values)
	}

	// Buffers of other sizes, a TPM that does not state its buffer, an
	// index without padding, a busy TPM and a device without a resource
	// manager.
	for name, change := range map[string]func(tpm *azurevtpmtest.TPM) int{
		"a small buffer":       func(tpm *azurevtpmtest.TPM) int { tpm.NVBufferMax = 100; return 26 },
		"a large buffer":       func(tpm *azurevtpmtest.TPM) int { tpm.NVBufferMax = 4000; return 2 },
		"no stated buffer":     func(tpm *azurevtpmtest.TPM) int { tpm.NVBufferMax = -1; return 6 },
		"an index of the size": func(tpm *azurevtpmtest.TPM) int { tpm.Index = fixture.Report; return 3 },
		"a busy TPM": func(tpm *azurevtpmtest.TPM) int {
			tpm.Busy = map[uint32]int{azurevtpmtest.GetCapability: 2, azurevtpmtest.NVRead: 4, azurevtpmtest.TPMQuote: 3, azurevtpmtest.PCRRead: 1}
			return 7
		},
		"no resource manager": func(tpm *azurevtpmtest.TPM) int {
			tpm.Unavailable = map[string]error{azurevtpmtest.ResourceManagerDevice: fs.ErrNotExist}
			return 3
		},
	} {
		tpm := machine()
		reads := change(tpm) + 1
		report, err := collect(tpm)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if tpm.Count(azurevtpmtest.NVRead) != reads {
			t.Fatalf("%s: %d reads of the index, want %d", name, tpm.Count(azurevtpmtest.NVRead), reads)
		}
		settled(t, tpm)
		passes(name, report)
	}
	// The largest read is bounded, whatever the TPM states.
	tpm := machine()
	tpm.NVBufferMax = 60000
	tpm.Index = append(append([]byte(nil), fixture.TPM.Index...), make([]byte, 4096)...)
	if _, err := collect(tpm); err != nil {
		t.Fatal(err)
	}
	for _, command := range tpm.Commands() {
		if command.Code == azurevtpmtest.NVRead && binary.BigEndian.Uint16(command.Raw[len(command.Raw)-4:]) > 2048 {
			t.Fatalf("a read of %d bytes", binary.BigEndian.Uint16(command.Raw[len(command.Raw)-4:]))
		}
	}

	// A PCR that is extended between the quote and the read.
	for extensions, quotes := range map[int]int{1: 2, 2: 3} {
		tpm := machine()
		tpm.Extend = extensions
		report, err := collect(tpm)
		if err != nil || tpm.Count(azurevtpmtest.TPMQuote) != quotes || tpm.Count(azurevtpmtest.PCRRead) != 3*quotes {
			t.Fatalf("%d extensions: %v, %d quotes", extensions, err, tpm.Count(azurevtpmtest.TPMQuote))
		}
		settled(t, tpm)
		parts := azurevtpmtest.Decode(t, report)
		if bytes.Equal(parts.PCRs[10], fixture.Values[10]) {
			t.Fatal("the evidence holds the PCR value from before the extension")
		}
		// The PCR values differ from those of the fixture, so its own
		// expectations do not apply; the appraiser accepts the evidence.
		evidence := fixture.Evidence
		evidence.Report = report
		if claims, err := appraise(evidence, attest.Options{EmulationRoot: fixture.Root}); err != nil || claims.Measurements["PCR10"] != hex.EncodeToString(parts.PCRs[10]) {
			t.Fatalf("%d extensions: %v\n%s", extensions, err, describe(claims))
		}
	}
	tpm = machine()
	tpm.Extend = 3
	if _, err := collect(tpm); err == nil || !strings.Contains(err.Error(), "the PCRs changed between the quote and reading them, 3 times") || tpm.Count(azurevtpmtest.TPMQuote) != 3 {
		t.Fatalf("PCRs that keep changing: %v", err)
	}
	settled(t, tpm)

	// A report in the index that is not a report.
	tpm = machine()
	tpm.Index = append([]byte(nil), fixture.TPM.Index...)
	tpm.Index[4] = 9
	if _, err := collect(tpm); err == nil || !strings.Contains(err.Error(), "NV index 0x01400001: version 9 of the HCL report is not supported") || tpm.Count(azurevtpmtest.TPMQuote) != 0 {
		t.Fatalf("a report of another version: %v", err)
	}
	settled(t, tpm)
}

func TestCollectFailures(t *testing.T) {
	fixture := azurevtpmtest.New(t, azurevtpmtest.Options{})
	binding := azurevtpmtest.Binding(fixture.Request)
	names := map[uint32]string{
		azurevtpmtest.GetCapability: "TPM2_GetCapability",
		azurevtpmtest.NVReadPublic:  "TPM2_NV_ReadPublic",
		azurevtpmtest.NVRead:        "TPM2_NV_Read",
		azurevtpmtest.TPMQuote:      "TPM2_Quote",
		azurevtpmtest.PCRRead:       "TPM2_PCR_Read",
	}
	// How often each command is sent in a collection.
	counts := map[uint32]int{azurevtpmtest.GetCapability: 3, azurevtpmtest.NVReadPublic: 1, azurevtpmtest.NVRead: 4, azurevtpmtest.TPMQuote: 1, azurevtpmtest.PCRRead: 3}
	for code, count := range counts {
		for after := 0; after < count; after++ {
			for _, failure := range []azurevtpmtest.Failure{{After: after, Code: azurevtpmtest.RCFailure}, {After: after, Err: errors.New("input/output error")}} {
				tpm := azurevtpmtest.NewTPM(fixture.TPM.Index, fixture.Key, fixture.Values)
				tpm.Fail = map[uint32]azurevtpmtest.Failure{code: failure}
				report, endorsements, err := NewCollectorWith(tpm.Open, fixture.IMDS).Collect(context.Background(), binding)
				want := names[code] + " failed with response code 0x101"
				if failure.Err != nil {
					want = "send " + names[code] + ": input/output error"
				}
				if err == nil || report != nil || endorsements != nil || !strings.Contains(err.Error(), "collect Azure vTPM evidence: "+want) {
					t.Fatalf("%s fails after %d: %v", names[code], after, err)
				}
				if tpm.Count(code) != after+1 {
					t.Fatalf("%s fails after %d: sent %d times", names[code], after, tpm.Count(code))
				}
				settled(t, tpm)
			}
		}
		// A TPM that stays busy.
		tpm := azurevtpmtest.NewTPM(fixture.TPM.Index, fixture.Key, fixture.Values)
		tpm.Busy = map[uint32]int{code: 1000}
		if _, _, err := NewCollectorWith(tpm.Open, fixture.IMDS).Collect(context.Background(), binding); err == nil || !strings.Contains(err.Error(), names[code]+" failed with response code 0x922") {
			t.Fatalf("%s stays busy: %v", names[code], err)
		}
		settled(t, tpm)
	}
	if len(fixture.IMDS.Requests()) != 0 {
		t.Fatal("the metadata service was asked after the TPM failed")
	}

	// Responses that are not what the command returns.
	cut := func(by int) func(response []byte) []byte {
		return func(response []byte) []byte {
			response = append([]byte(nil), response[:len(response)-by]...)
			binary.BigEndian.PutUint32(response[2:], uint32(len(response)))
			return response
		}
	}
	grown := func(response []byte) []byte {
		response = append(append([]byte(nil), response...), 0)
		binary.BigEndian.PutUint32(response[2:], uint32(len(response)))
		return response
	}
	at := func(offset int, value byte) func(response []byte) []byte {
		return func(response []byte) []byte {
			response = append([]byte(nil), response...)
			response[offset] = value
			return response
		}
	}
	for name, test := range map[string]struct {
		code   uint32
		change func(response []byte) []byte
		want   string
	}{
		"a short public area":         {azurevtpmtest.NVReadPublic, cut(1), "TPM2_NV_ReadPublic: the response is not the public area and the name of an NV index"},
		"a long public area":          {azurevtpmtest.NVReadPublic, grown, "TPM2_NV_ReadPublic: the response is not the public area"},
		"the public area of another":  {azurevtpmtest.NVReadPublic, at(15, 2), "TPM2_NV_ReadPublic: the response describes NV index 0x01400002"},
		"a short read":                {azurevtpmtest.NVRead, cut(6), "TPM2_NV_Read: the response"},
		"fewer bytes than asked for":  {azurevtpmtest.NVRead, at(15, 0x1f), "TPM2_NV_Read: the response does not hold the 32 bytes that were asked for"},
		"a quote without a signature": {azurevtpmtest.TPMQuote, func(response []byte) []byte { return cut(len(response) - 147 + 5)(response) }, "TPM2_Quote: the response"},
		"a quote that is none":        {azurevtpmtest.TPMQuote, at(16, 0xfe), "TPM2_Quote: the attestation structure begins with 0xfe544347"},
		"PCRs of another bank":        {azurevtpmtest.PCRRead, at(19, 0x0c), "TPM2_PCR_Read: the response does not state one selection of the SHA-256 bank"},
		"more PCRs than values":       {azurevtpmtest.PCRRead, at(22, 0x01), "TPM2_PCR_Read: PCR 8 has 0 bytes"},
		"more values than PCRs":       {azurevtpmtest.PCRRead, at(21, 0x7f), "TPM2_PCR_Read: the response does not hold the PCR values that it states"},
		"another count of values":     {azurevtpmtest.PCRRead, at(27, 7), "TPM2_PCR_Read: the response does not hold the PCR values that it states"},
		"a PCR of 31 bytes":           {azurevtpmtest.PCRRead, at(29, 31), "TPM2_PCR_Read: PCR 0 has 31 bytes"},
		"fewer PCRs than stated":      {azurevtpmtest.PCRRead, cut(34), "TPM2_PCR_Read: PCR 7 has 0 bytes"},
		"no PCR":                      {azurevtpmtest.PCRRead, func(response []byte) []byte { return at(27, 0)(at(21, 0)(cut(8 * 34)(response))) }, "TPM2_PCR_Read: the TPM has no SHA-256 bank"},
		"a response of another size":  {azurevtpmtest.PCRRead, at(5, 0), "TPM2_PCR_Read: the response states"},
		"a response without a header": {azurevtpmtest.GetCapability, func(response []byte) []byte { return response[:9] }, "TPM2_GetCapability: a response of 9 bytes is shorter than the header"},
		"capabilities of another":     {azurevtpmtest.GetCapability, at(14, 2), "TPM2_GetCapability: the response is for capability 0x2"},
	} {
		tpm := azurevtpmtest.NewTPM(fixture.TPM.Index, fixture.Key, fixture.Values)
		tpm.Mangle = func(code uint32, response []byte) []byte {
			if code == test.code {
				return test.change(response)
			}
			return response
		}
		if _, _, err := NewCollectorWith(tpm.Open, fixture.IMDS).Collect(context.Background(), binding); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: %v", name, err)
		}
		settled(t, tpm)
	}

	// A TPM that answers the second read of PCRs with one of the first.
	tpm := azurevtpmtest.NewTPM(fixture.TPM.Index, fixture.Key, fixture.Values)
	reads := 0
	tpm.Mangle = func(code uint32, response []byte) []byte {
		if code == azurevtpmtest.PCRRead {
			if reads++; reads == 2 {
				return at(21, 0x01)(at(22, 0x7f)(response))
			}
		}
		return response
	}
	if _, _, err := NewCollectorWith(tpm.Open, fixture.IMDS).Collect(context.Background(), binding); err == nil || !strings.Contains(err.Error(), "TPM2_PCR_Read: the TPM returned PCR 0, which was not asked for") {
		t.Fatalf("a PCR that was not asked for: %v", err)
	}
	settled(t, tpm)

	// Devices.
	for name, test := range map[string]struct {
		unavailable map[string]error
		want        string
	}{
		"no device":     {map[string]error{azurevtpmtest.ResourceManagerDevice: fs.ErrNotExist, azurevtpmtest.DirectDevice: fs.ErrNotExist}, "open the virtual TPM: the machine has no TPM device"},
		"no permission": {map[string]error{azurevtpmtest.ResourceManagerDevice: fs.ErrNotExist, azurevtpmtest.DirectDevice: fs.ErrPermission}, "open the virtual TPM: open /dev/tpm0: permission denied"},
	} {
		tpm := &azurevtpmtest.TPM{Unavailable: test.unavailable}
		if _, _, err := NewCollectorWith(tpm.Open, fixture.IMDS).Collect(context.Background(), binding); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, _, err := NewCollectorWith(nil, nil).Collect(context.Background(), binding); err == nil || !strings.Contains(err.Error(), "TPM device is not configured") {
		t.Fatalf("no opener: %v", err)
	}
}

func TestCollectCancellation(t *testing.T) {
	for _, hardware := range bothKinds {
		fixture := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: hardware})
		binding := azurevtpmtest.Binding(fixture.Request)
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := NewCollectorWith(fixture.TPM.Open, fixture.IMDS).Collect(cancelled, binding); !errors.Is(err, context.Canceled) || len(fixture.TPM.Commands()) != 0 {
			t.Fatalf("a cancelled collection: %v, %d commands", err, len(fixture.TPM.Commands()))
		}
		// The context ends after each command of a collection in turn.
		total := 12
		for stop := 4; stop <= total; stop++ {
			tpm := azurevtpmtest.NewTPM(fixture.TPM.Index, fixture.Key, fixture.Values)
			ctx, cancel := context.WithCancel(context.Background())
			seen := 0
			tpm.OnCommand = func(uint32) {
				if seen++; seen == stop {
					cancel()
				}
			}
			imds := &azurevtpmtest.IMDS{Quotes: fixture.IMDS.Quotes, VCEK: fixture.IMDS.VCEK}
			report, endorsements, err := NewCollectorWith(tpm.Open, imds).Collect(ctx, binding)
			cancel()
			if !errors.Is(err, context.Canceled) || report != nil || endorsements != nil {
				t.Fatalf("%s: cancelled after command %d: %v", hardware, stop, err)
			}
			if len(tpm.Commands()) != stop && stop != total {
				t.Fatalf("%s: cancelled after command %d: %d commands were sent", hardware, stop, len(tpm.Commands()))
			}
			settled(t, tpm)
		}
	}
}

func TestCollectAndTheMetadataService(t *testing.T) {
	unreachable := errors.New("dial tcp4 169.254.169.254:80: connect: network is unreachable")

	// TDX: the TD quote is part of the evidence.
	td := azurevtpmtest.New(t, azurevtpmtest.Options{Hardware: HardwareTDX})
	binding := azurevtpmtest.Binding(td.Request)
	huge, _ := jsonQuote(make([]byte, maxEndorsementSize+1))
	for name, test := range map[string]struct {
		imds *azurevtpmtest.IMDS
		want string
	}{
		"unreachable":           {&azurevtpmtest.IMDS{Unreachable: unreachable}, "network is unreachable"},
		"a redirect":            {&azurevtpmtest.IMDS{Location: "http://example.com/acc/tdquote"}, "the service answered with status 302"},
		"an error":              {&azurevtpmtest.IMDS{Status: http.StatusInternalServerError, Body: []byte(`{"quote":"AAAA"}`)}, "the service answered with status 500"},
		"another report":        {&azurevtpmtest.IMDS{Quotes: map[string][]byte{}}, "the service answered with status 400"},
		"not JSON":              {&azurevtpmtest.IMDS{Body: []byte("<html>")}, "the response is not a JSON document"},
		"no quote":              {&azurevtpmtest.IMDS{Body: []byte(`{}`)}, "the response holds no quote in base64url"},
		"a quote in base64":     {&azurevtpmtest.IMDS{Body: []byte(`{"quote":"+/+/"}`)}, "the response holds no quote in base64url"},
		"a large quote":         {&azurevtpmtest.IMDS{Body: huge}, "more than 16384"},
		"a very large response": {&azurevtpmtest.IMDS{Body: make([]byte, maxMetadataResponse+1)}, "the response exceeds 65536 bytes"},
	} {
		imds := test.imds
		report, endorsements, err := NewCollectorWith(td.TPM.Open, imds).Collect(context.Background(), binding)
		if err == nil || report != nil || endorsements != nil {
			t.Fatalf("%s: the collection succeeded", name)
		}
		for _, text := range []string{test.want, "the TD quote of a TDX guest is issued by the instance metadata service (http://169.254.169.254/acc/tdquote), which did not answer",
			"the guest needs a network interface from which 169.254.169.254 is reached, and an image that brings up no network has none"} {
			if !strings.Contains(err.Error(), text) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if requests := imds.Requests(); len(requests) != 1 || requests[0].URL != azurevtpmtest.TDQuoteURL {
			t.Fatalf("%s: requests = %v", name, requests)
		}
	}
	if _, _, err := NewCollectorWith(td.TPM.Open, nil).Collect(context.Background(), binding); err == nil || !strings.Contains(err.Error(), "no client for the instance metadata service is configured") {
		t.Fatalf("no client: %v", err)
	}
	// A quote in base64url with padding is taken.
	padded, _ := jsonQuote(td.Endorsement)
	padded = bytes.Replace(padded, []byte(`"}`), []byte(`=="}`), 1)
	if _, endorsements, err := NewCollectorWith(td.TPM.Open, &azurevtpmtest.IMDS{Body: padded}).Collect(context.Background(), binding); err != nil || !bytes.Equal(endorsements[0], td.Endorsement) {
		t.Fatalf("a padded quote: %v", err)
	}
	settled(t, td.TPM)

	// SEV-SNP: the certificate is optional, and nothing but it is asked for.
	snp := azurevtpmtest.New(t, azurevtpmtest.Options{})
	for name, imds := range map[string]*azurevtpmtest.IMDS{
		"unreachable":       {Unreachable: unreachable},
		"no certificate":    {},
		"an error":          {Status: http.StatusServiceUnavailable},
		"not JSON":          {Body: []byte("<html>")},
		"not a certificate": {Body: []byte(`{"vcekCert":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}`)},
		"a key":             {Body: []byte(`{"vcekCert":"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"}`)},
		"a redirect":        {Location: "http://example.com/"},
	} {
		report, endorsements, err := NewCollectorWith(snp.TPM.Open, imds).Collect(context.Background(), binding)
		if err != nil || len(endorsements) != 0 || len(imds.Requests()) != 1 || imds.Requests()[0].URL != azurevtpmtest.VCEKURL {
			t.Fatalf("%s: %v, %d endorsements", name, err, len(endorsements))
		}
		// The evidence is complete once a verifier has the certificate.
		evidence := snp.Evidence
		evidence.Report, evidence.Endorsements = report, [][]byte{snp.Endorsement}
		if claims, err := appraise(evidence, attest.Options{EmulationRoot: snp.Root}); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, describe(claims))
		}
	}
	if report, endorsements, err := NewCollectorWith(snp.TPM.Open, nil).Collect(context.Background(), binding); err != nil || report == nil || endorsements != nil {
		t.Fatalf("without a client: %v", err)
	}
	settled(t, snp.TPM)

	// The client of the collector: no proxy, no redirect, one address.
	client := metadataClient()
	transport := client.Transport.(*http.Transport)
	if transport.Proxy != nil || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse || client.Timeout == 0 || client.Timeout > 30*time.Second {
		t.Fatal("the client of the metadata service uses a proxy, follows redirects or has no timeout")
	}
	for _, address := range []string{"http://example.invalid/acc/tdquote", "http://169.254.169.254:8080/", "http://169.254.169.253/", "https://169.254.169.254/", "http://[fe80::1]/"} {
		request, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if response, err := client.Do(request); err == nil || !strings.Contains(err.Error(), "only the instance metadata service at 169.254.169.254 is contacted") {
			if response != nil {
				response.Body.Close()
			}
			t.Fatalf("%s: %v", address, err)
		}
	}
}

func jsonQuote(quote []byte) ([]byte, error) {
	return []byte(`{"quote":"` + base64.RawURLEncoding.EncodeToString(quote) + `"}`), nil
}

func sample(t *testing.T, name string) []byte {
	t.Helper()
	encoded, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(name, ".hex") {
		return encoded
	}
	data, err := hex.DecodeString(strings.Join(strings.Fields(string(encoded)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestGenuineSamples reads the HCL reports and the TPM quote that
// kinvolk/azure-cvm-tooling recorded on Azure confidential VMs. The
// reports, the certificate and the quote are of different machines, and no
// TD quote was recorded, so no sample passes as a whole; each part is
// checked as far as it goes.
func TestGenuineSamples(t *testing.T) {
	// The report of an SEV-SNP guest: its report data is the hash of its
	// runtime claims, and AMD's pinned root signs it.
	snp, err := parseHCLReport(sample(t, "hcl-report-snp.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if snp.Hardware != HardwareSEVSNP || snp.Version != 1 || snp.Size != 1819 || len(snp.RuntimeClaims) != 583 || snp.HashType != hashTypeSHA256 {
		t.Fatalf("SEV-SNP sample = %+v", snp)
	}
	reportData, _ := snp.reportData()
	if !bytes.Equal(snp.HardwareReport[0x50:0x90], reportData[:]) {
		t.Fatal("the report data of the SEV-SNP sample is not the hash of its runtime claims")
	}
	claims, err := parseRuntimeClaims(snp.RuntimeClaims)
	if err != nil {
		t.Fatal(err)
	}
	key, err := claims.attestationKey()
	if err != nil || key.N.BitLen() != 2048 || key.E != 65537 {
		t.Fatalf("attestation key of the SEV-SNP sample: %v", err)
	}
	if configuration := claims.configuration(); configuration["vm-secure-boot"] != "true" || configuration["vm-current-time"] != "1678652405" ||
		configuration["vm-vmUniqueId"] != "BAEFD3E1-184B-4C4C-AB88-0BDAD260505F" {
		t.Fatalf("configuration = %v", configuration)
	}
	block, _ := pem.Decode(sample(t, "certs.pem"))
	if block == nil {
		t.Fatal("no VCEK certificate")
	}
	vcek, err := x509.ParseCertificate(block.Bytes)
	if err != nil || vcek.Subject.CommonName != "SEV-VCEK" {
		t.Fatalf("VCEK certificate: %v", err)
	}
	// The certificate that was recorded chains to AMD's pinned root, but it
	// is the certificate of another chip than that of the report: the
	// signature of the report cannot be checked with what was recorded.
	extensions, err := kds.VcekCertificateExtensions(vcek)
	if err != nil {
		t.Fatal(err)
	}
	if chip := snp.HardwareReport[0x1a0:0x1e0]; bytes.Equal(extensions.HWID, chip) || len(extensions.HWID) != len(chip) {
		t.Fatal("the recorded certificate is that of the chip of the recorded report")
	}
	recorded := time.Unix(1678652405, 0)
	options := attest.Options{Now: recorded, CollateralDir: t.TempDir()}
	hardware, err := sevsnp.AppraiseReport(context.Background(), snp.HardwareReport, block.Bytes, reportData, options)
	requireFailure(t, hardware, err, "report-signature", "the report is not signed by the VCEK")
	if hardware.Links[0].Name != "vendor-chain" || hardware.Links[0].Detail != "VCEK certificate chains to the AMD root pinned in this binary" || hardware.Rooted != attest.RootedUnsigned {
		t.Fatalf("the SEV-SNP report of the sample:\n%s", describe(hardware))
	}

	// The quote of another machine, under the key that was recorded with it.
	recordedQuote := sample(t, "quote.hex")
	read := func() []byte {
		size := binary.LittleEndian.Uint64(recordedQuote)
		data := recordedQuote[8 : 8+size]
		recordedQuote = recordedQuote[8+size:]
		return data
	}
	rawSignature, attestation := read(), read()
	count := binary.LittleEndian.Uint64(recordedQuote)
	values := make([][]byte, 0, count)
	for index := uint64(0); index < count; index++ {
		values = append(values, recordedQuote[8+32*index:8+32*index+32])
	}
	if len(recordedQuote) != int(8+32*count) || count != PCRCount {
		t.Fatalf("the recorded quote has %d PCR values and %d bytes", count, len(recordedQuote))
	}
	signature := binary.BigEndian.AppendUint16(nil, algorithmRSASSA)
	signature = binary.BigEndian.AppendUint16(signature, algorithmSHA256)
	signature = append(binary.BigEndian.AppendUint16(signature, uint16(len(rawSignature))), rawSignature...)
	block, _ = pem.Decode(sample(t, "akpub.pem"))
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySignature(public.(*rsa.PublicKey), attestation, signature); err != nil {
		t.Fatalf("the recorded quote under the recorded key: %v", err)
	}
	quote, err := parseQuote(attestation)
	if err != nil || string(quote.ExtraData) != "challenge" || quote.Firmware != 0x2020031200120003 {
		t.Fatalf("recorded quote = %+v, %v", quote, err)
	}
	if err := quote.covers(values); err != nil {
		t.Fatalf("the recorded PCR values: %v", err)
	}
	if verifySignature(key, attestation, signature) == nil {
		t.Fatal("the recorded quote verifies under the key of the SEV-SNP sample, which is of another machine")
	}

	// As evidence, the report and the quote fail where the samples end: at
	// the signature of the report.
	report, err := encodeContainer(container{Version: 1, HCLReport: sample(t, "hcl-report-snp.hex")[:snp.Size], Quote: attestation, Signature: signature, PCRs: values})
	if err != nil {
		t.Fatal(err)
	}
	evidence := attest.Evidence{Version: attest.EvidenceVersion, TEE: TEE, Nonce: bytes.Repeat([]byte{1}, 32), KeyHash: make([]byte, 32), Report: report, Endorsements: [][]byte{vcek.Raw}}
	appraised, err := appraise(evidence, options)
	requireFailure(t, appraised, err, "report-signature", "the report is not signed by the VCEK")
	if appraised.Rooted != attest.RootedUnsigned || !reflect.DeepEqual(linkNames(appraised), []string{"vendor-chain", "report-signature"}) || appraised.TCB["vm-secure-boot"] != "" {
		t.Fatalf("SEV-SNP sample as evidence:\n%s", describe(appraised))
	}
	// The certificate is not valid before it was issued.
	early := options
	early.Now = time.Date(2022, 12, 1, 0, 0, 0, 0, time.UTC)
	appraised, err = appraise(evidence, early)
	requireFailure(t, appraised, err, "vendor-chain", "")

	// The report of a TDX guest: the report data of its TD report is the
	// hash of its runtime claims. Without a TD quote nothing is verified.
	td, err := parseHCLReport(sample(t, "hcl-report-tdx.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if td.Hardware != HardwareTDX || td.Version != 2 || td.Size != 2438 || len(td.RuntimeClaims) != 1202 || len(td.HardwareReport) != tdReportSize {
		t.Fatalf("TDX sample = %+v", td)
	}
	reportData, _ = td.reportData()
	if !bytes.Equal(td.HardwareReport[tdReportData:tdReportData+64], reportData[:]) || td.HardwareReport[0] != 0x81 {
		t.Fatal("the report data of the TDX sample is not the hash of its runtime claims")
	}
	claims, err = parseRuntimeClaims(td.RuntimeClaims)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := claims.attestationKey(); err != nil || key.N.BitLen() != 2048 {
		t.Fatalf("attestation key of the TDX sample: %v", err)
	}
	if configuration := claims.configuration(); configuration["vm-secure-boot"] != "false" || configuration["vm-tpm-persisted"] != "false" || configuration["vm-user-data"] != "" {
		t.Fatalf("configuration = %v", configuration)
	}
	report, err = encodeContainer(container{Version: 1, HCLReport: sample(t, "hcl-report-tdx.hex")[:td.Size], Quote: attestation, Signature: signature, PCRs: values})
	if err != nil {
		t.Fatal(err)
	}
	evidence.Report, evidence.Endorsements = report, nil
	appraised, err = appraise(evidence, options)
	requireFailure(t, appraised, err, "report-format", "needs one endorsement, the TD quote")
}
