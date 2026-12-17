package emulate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/tdx"
	"github.com/shore-technologies/teesta/internal/attest/tdx/tdxtest"
)

// A TDX chain needs P-256 keys only, so every test makes its own.
func tdxTestChain(t *testing.T) (*TDXChain, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "emulation", "tdx")
	chain, err := LoadOrCreateTDXChain(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return chain, dir
}

func tdxTestMeasurements() TDXMeasurements {
	var measurements TDXMeasurements
	copy(measurements.MRTD[:], bytes.Repeat([]byte{0xd1}, 48))
	copy(measurements.RTMR1[:], bytes.Repeat([]byte{0xd2}, 48))
	copy(measurements.RTMR2[:], bytes.Repeat([]byte{0xd3}, 48))
	return measurements
}

func tdxEmulatedEvidence(t *testing.T, chain *TDXChain, measurements TDXMeasurements, request attest.Request) attest.Evidence {
	t.Helper()
	var keyHash [attest.KeyHashSize]byte
	copy(keyHash[:], request.KeyHash)
	quote, err := chain.SignQuote(measurements, attest.Binding(keyHash, request.Nonce, request.UserData))
	if err != nil {
		t.Fatal(err)
	}
	return attest.Evidence{Version: attest.EvidenceVersion, TEE: tdx.TEE, Nonce: request.Nonce, KeyHash: request.KeyHash, UserData: request.UserData, Report: quote}
}

func registerTDXAppraiser(t *testing.T) {
	t.Helper()
	if _, exists := attest.AppraiserFor(tdx.TEE); !exists {
		if err := attest.RegisterAppraiser(tdx.NewAppraiser()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTDXChainIsPersistentAndMarkedTestOnly(t *testing.T) {
	chain, dir := tdxTestChain(t)
	for _, certificate := range []struct {
		certificate *x509.Certificate
		commonName  string
	}{
		{chain.RootCA, "Intel SGX Root CA"}, {chain.PlatformCA, "Intel SGX PCK Platform CA"}, {chain.PCK, "Intel SGX PCK Certificate"},
	} {
		subject := certificate.certificate.Subject.String()
		if !strings.Contains(subject, "SERIALNUMBER="+Marker) || !strings.Contains(subject, "CN="+certificate.commonName) ||
			!strings.Contains(subject, "O="+strings.ReplaceAll(TDXOrganization, ",", `\,`)) || strings.Contains(subject, "Intel Corporation") {
			t.Errorf("subject %q is not marked or misnamed", subject)
		}
		if certificate.certificate.PublicKeyAlgorithm != x509.ECDSA || certificate.certificate.SignatureAlgorithm != x509.ECDSAWithSHA256 {
			t.Errorf("certificate %q is not an ECDSA certificate signed with SHA-256", subject)
		}
	}
	if !chain.RootCA.IsCA || !chain.PlatformCA.IsCA || chain.PCK.IsCA {
		t.Error("the certificate authorities of the chain are not the root and the platform CA")
	}
	for name, mode := range map[string]os.FileMode{"pck.key": 0600, "chain.pem": 0644, "root.pem": 0644} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v, want mode %04o", name, info, err, mode)
		}
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
		t.Errorf("chain directory: %v, %v", info, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Errorf("chain directory holds %d files, want 3 (no key of a certificate authority)", len(entries))
	}
	root, err := os.ReadFile(chain.Root)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(root)
	if block == nil || !bytes.Equal(block.Bytes, chain.RootCA.Raw) || len(bytes.TrimSpace(rest)) != 0 || strings.Contains(string(root), "PRIVATE") {
		t.Fatalf("emulation root:\n%s", root)
	}

	again, err := LoadOrCreateTDXChain(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !again.PCK.Equal(chain.PCK) || !again.PlatformCA.Equal(chain.PlatformCA) || !again.RootCA.Equal(chain.RootCA) || again.Root != chain.Root {
		t.Fatal("loading the directory again gave another chain")
	}
	// The root file is written again when it is lost.
	if err := os.Remove(chain.Root); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateTDXChain(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	if restored, err := os.ReadFile(chain.Root); err != nil || !bytes.Equal(restored, root) {
		t.Fatalf("restored emulation root: %v", err)
	}
	other, _ := tdxTestChain(t)
	if other.RootCA.Equal(chain.RootCA) || other.PCK.Equal(chain.PCK) {
		t.Fatal("two directories hold the same chain")
	}
}

func TestTDXChainRejectsDamagedDirectories(t *testing.T) {
	_, dir := tdxTestChain(t)
	snp, snpDir := testChain(t)
	_ = snp
	copyChain := func(t *testing.T) string {
		t.Helper()
		target := t.TempDir()
		for _, name := range []string{"pck.key", "chain.pem", "root.pem"} {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			mode := os.FileMode(0644)
			if name == "pck.key" {
				mode = 0600
			}
			if err := os.WriteFile(filepath.Join(target, name), data, mode); err != nil {
				t.Fatal(err)
			}
		}
		return target
	}
	write := func(t *testing.T, path string, data []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	// mixed writes a chain whose root CA, platform CA and PCK certificate
	// come from the chains of the given directories.
	mixed := func(t *testing.T, dir string, sources ...string) {
		t.Helper()
		var blocks [][]byte
		for position, source := range sources {
			data, err := os.ReadFile(filepath.Join(source, "chain.pem"))
			if err != nil {
				t.Fatal(err)
			}
			var block *pem.Block
			for index := 0; index <= position; index++ {
				if block, data = pem.Decode(data); block == nil {
					t.Fatalf("%s holds no certificate %d", source, position)
				}
			}
			blocks = append(blocks, block.Bytes)
		}
		write(t, filepath.Join(dir, "chain.pem"), certificatePEM(blocks...), 0644)
	}
	_, otherDir := tdxTestChain(t)
	for name, item := range map[string]struct {
		damage func(t *testing.T, dir string)
		now    time.Time
		want   string
	}{
		"key readable by others": {func(t *testing.T, dir string) {
			if err := os.Chmod(filepath.Join(dir, "pck.key"), 0640); err != nil {
				t.Fatal(err)
			}
		}, time.Now(), "accessible to other users"},
		"missing key": {func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "pck.key")); err != nil {
				t.Fatal(err)
			}
		}, time.Now(), "read the PCK key"},
		"key that is not PEM": {func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "pck.key"), []byte("key"), 0600)
		}, time.Now(), "is not PEM"},
		"key of another chain": {func(t *testing.T, dir string) {
			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := x509.MarshalPKCS8PrivateKey(other)
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "pck.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0600)
		}, time.Now(), "does not belong to the certificate"},
		"truncated chain": {func(t *testing.T, dir string) {
			root, err := os.ReadFile(filepath.Join(dir, "root.pem"))
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "chain.pem"), root, 0644)
		}, time.Now(), "holds 1 certificates"},
		"certificate that is not one": {func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "chain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00}}), 0644)
		}, time.Now(), "holds an invalid certificate"},
		"chain of another TEE": {func(t *testing.T, dir string) {
			chain, err := os.ReadFile(filepath.Join(snpDir, "chain.pem"))
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "chain.pem"), chain, 0644)
		}, time.Now(), "of a TDX emulation chain"},
		"platform CA of another chain": {func(t *testing.T, dir string) {
			mixed(t, dir, dir, otherDir, dir)
		}, time.Now(), "is broken"},
		"root CA of another chain": {func(t *testing.T, dir string) {
			mixed(t, dir, otherDir, dir, dir)
		}, time.Now(), "is broken"},
		"PCK certificate of another chain": {func(t *testing.T, dir string) {
			mixed(t, dir, dir, dir, otherDir)
		}, time.Now(), "is broken"},
		"PCK certificate and key of another chain": {func(t *testing.T, dir string) {
			mixed(t, dir, dir, dir, otherDir)
			key, err := os.ReadFile(filepath.Join(otherDir, "pck.key"))
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "pck.key"), key, 0600)
		}, time.Now(), "is broken"},
		"chain without the marker": {func(t *testing.T, dir string) {
			// A chain in the format of Intel's that TEESTA did not create.
			foreign := tdxtest.NewChain(t)
			encoded, err := x509.MarshalPKCS8PrivateKey(foreign.PCKKey)
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "pck.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0600)
			write(t, filepath.Join(dir, "chain.pem"), certificatePEM(foreign.Root.Raw, foreign.Platform.Raw, foreign.PCK.Raw), 0644)
		}, time.Now(), "is not a TEESTA emulation certificate"},
		"expired": {func(*testing.T, string) {}, time.Now().Add(11 * 365 * 24 * time.Hour), "expired on"},
	} {
		t.Run(name, func(t *testing.T) {
			damaged := copyChain(t)
			item.damage(t, damaged)
			if _, err := LoadOrCreateTDXChain(damaged, item.now); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}
}

func TestEmulatedTDXQuoteVerifiesUnderItsRootOnly(t *testing.T) {
	registerTDXAppraiser(t)
	chain, dir := tdxTestChain(t)
	root, err := os.ReadFile(chain.Root)
	if err != nil {
		t.Fatal(err)
	}
	measurements := tdxTestMeasurements()
	request := testRequest()
	evidence := tdxEmulatedEvidence(t, chain, measurements, request)
	computed := func(value [48]byte) attest.Measurement {
		return attest.Measurement{Status: "computed", Algorithm: "sha384", Value: hex.EncodeToString(value[:])}
	}
	expected := attest.MeasurementFile{Target: "tdx", Family: "tdx", Measurements: map[string]attest.Measurement{
		"MRTD":  computed(measurements.MRTD),
		"RTMR0": {Status: "not-computed"},
		"RTMR1": computed(measurements.RTMR1),
		"RTMR2": computed(measurements.RTMR2),
	}}

	verdict := attest.Verify(context.Background(), evidence, expected, request.Nonce, attest.Options{
		EmulationRoot: root, KeyHash: request.KeyHash, MinimumTCB: hex.EncodeToString(TDXTEETCBSVN[:]),
	})
	if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.KeyType != "Intel PCK" || verdict.Debug {
		t.Fatalf("verdict under the emulation root:\n%s", verdict.Text())
	}
	text := verdict.Text()
	for _, want := range []string{
		"vendor-chain: pass (PCK certificate chains to the test-only emulation root; not an Intel root)",
		"report-signature: pass", "tcb-status: not-checked", "freshness: pass", "appraisal-policy: pass",
		"3 of 4 measurements compared, all match", "measurement RTMR0: not-compared",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("verdict lacks %q:\n%s", want, text)
		}
	}
	if len(verdict.Chain) != 3 || !strings.Contains(verdict.Chain[0].Subject, "CN=Intel SGX Root CA") || !strings.Contains(verdict.Chain[2].Subject, "CN=Intel SGX PCK Certificate") {
		t.Fatalf("chain of the verdict = %#v", verdict.Chain)
	}
	for _, certificate := range verdict.Chain {
		if !strings.Contains(certificate.Subject, Marker) || !strings.Contains(certificate.Subject, "TEESTA emulation") {
			t.Errorf("certificate %q of the verdict is not marked", certificate.Subject)
		}
	}
	if verdict.TCB["tee-tcb-svn"] != hex.EncodeToString(TDXTEETCBSVN[:]) || verdict.TCB["qe-vendor-id"] != hex.EncodeToString([]byte(TDXQEVendorID)) || verdict.TCB["status"] != "" {
		t.Fatalf("TCB = %#v", verdict.TCB)
	}

	// The registers that the build does not compute are zero.
	inspected := attest.Inspect(context.Background(), evidence, request.Nonce, attest.Options{EmulationRoot: root})
	if !inspected.Passed() || len(inspected.Measurements) != 5 {
		t.Fatalf("inspection:\n%s", inspected.Text())
	}
	for _, measurement := range inspected.Measurements {
		want := map[string]string{
			"MRTD": hex.EncodeToString(measurements.MRTD[:]), "RTMR0": strings.Repeat("00", 48), "RTMR1": hex.EncodeToString(measurements.RTMR1[:]),
			"RTMR2": hex.EncodeToString(measurements.RTMR2[:]), "RTMR3": strings.Repeat("00", 48),
		}[measurement.Name]
		if measurement.Reported != want || measurement.Status != "not-compared" {
			t.Errorf("%s = %s (%s), want %s", measurement.Name, measurement.Reported, measurement.Status, want)
		}
	}

	// Without the emulation root the chain is checked against Intel's root.
	hardware := attest.Verify(context.Background(), evidence, expected, request.Nonce, attest.Options{CollateralDir: t.TempDir()})
	if hardware.Passed() || hardware.Rooted != attest.RootedUnsigned || !strings.Contains(hardware.Text(), "vendor-chain: fail") || len(hardware.Measurements) != 0 {
		t.Fatalf("emulated evidence without the emulation root:\n%s", hardware.Text())
	}
	other, _ := tdxTestChain(t)
	otherRoot, err := os.ReadFile(other.Root)
	if err != nil {
		t.Fatal(err)
	}
	foreign := attest.Verify(context.Background(), evidence, expected, request.Nonce, attest.Options{EmulationRoot: otherRoot})
	if foreign.Passed() || foreign.Rooted != attest.RootedUnsigned || !strings.Contains(foreign.Text(), "vendor-chain: fail") || len(foreign.Measurements) != 0 {
		t.Fatalf("emulated evidence under the root of another chain:\n%s", foreign.Text())
	}

	replayed := attest.Verify(context.Background(), evidence, expected, bytes.Repeat([]byte{9}, 32), attest.Options{EmulationRoot: root})
	if replayed.Passed() {
		t.Fatal("emulated evidence passed for another nonce")
	}
	for _, offset := range []int{0x30, 0x30 + 0x88, 0x30 + 0x1A8, 0x27C, 0x27C + 0x40, len(evidence.Report) - 40} {
		modified := evidence
		modified.Report = append([]byte(nil), evidence.Report...)
		modified.Report[offset] ^= 1
		if attest.Verify(context.Background(), modified, expected, request.Nonce, attest.Options{EmulationRoot: root}).Passed() {
			t.Fatalf("a quote modified at offset 0x%x passed", offset)
		}
	}
	changed := expected
	changed.Measurements = map[string]attest.Measurement{"MRTD": computed(measurements.MRTD), "RTMR2": {Status: "computed", Value: strings.Repeat("00", 48)}}
	if mismatch := attest.Verify(context.Background(), evidence, changed, request.Nonce, attest.Options{EmulationRoot: root}); mismatch.Passed() || !strings.Contains(mismatch.Text(), "RTMR2: mismatch") {
		t.Fatalf("emulated evidence against another build:\n%s", mismatch.Text())
	}
	if above := attest.Verify(context.Background(), evidence, expected, request.Nonce, attest.Options{EmulationRoot: root, MinimumTCB: "06010900000000000000000000000000"}); above.Passed() || !strings.Contains(above.Text(), "appraisal-policy: fail") {
		t.Fatalf("emulated evidence below the minimum TCB:\n%s", above.Text())
	}

	// A chain that is loaded again has another attestation key and the same
	// root: its quotes verify under the root that was handed out before.
	again, err := LoadOrCreateTDXChain(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(again.attestationPublic, chain.attestationPublic) {
		t.Fatal("the attestation key was not made anew")
	}
	if later := attest.Verify(context.Background(), tdxEmulatedEvidence(t, again, measurements, request), expected, request.Nonce, attest.Options{EmulationRoot: root}); !later.Passed() {
		t.Fatalf("quote of the chain loaded again:\n%s", later.Text())
	}
	if _, err := (&TDXChain{}).SignQuote(measurements, [64]byte{}); err == nil {
		t.Fatal("a chain without keys signed a quote")
	}
}

func TestTDXMeasurementsAndResponder(t *testing.T) {
	chain, _ := tdxTestChain(t)
	measurements, err := ParseTDXMeasurements(map[string]string{
		"MRTD": strings.Repeat("a1", 48), "RTMR1": strings.Repeat("A2", 48), "RTMR2": strings.Repeat("a3", 48), "RTMR0": "", "kernel": "not a register",
	})
	if err != nil {
		t.Fatal(err)
	}
	if measurements.MRTD != [48]byte(bytes.Repeat([]byte{0xa1}, 48)) || measurements.RTMR1 != [48]byte(bytes.Repeat([]byte{0xa2}, 48)) ||
		measurements.RTMR2 != [48]byte(bytes.Repeat([]byte{0xa3}, 48)) || measurements.RTMR0 != [48]byte{} || measurements.RTMR3 != [48]byte{} {
		t.Fatalf("measurements = %x", measurements)
	}
	for name, values := range map[string]map[string]string{
		"is not hexadecimal": {"MRTD": "not hex"},
		"must be 48 bytes":   {"RTMR3": "abcd"},
	} {
		if _, err := ParseTDXMeasurements(values); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("error = %v, want %q", err, name)
		}
	}

	respond := chain.Respond(measurements)
	var reportData [64]byte
	copy(reportData[:], bytes.Repeat([]byte{0x44}, 64))
	first, err := respond(reportData)
	if err != nil {
		t.Fatal(err)
	}
	second, err := respond(reportData)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first[0x30+0x208:0x30+0x248], reportData[:]) || !bytes.Equal(first[0x30+0x88:0x30+0xB8], measurements.MRTD[:]) ||
		!bytes.Equal(first[0x30+0x178:0x30+0x1A8], measurements.RTMR1[:]) || !bytes.Equal(first[0x30+0x1A8:0x30+0x1D8], measurements.RTMR2[:]) {
		t.Fatal("the quote does not state the report data and the measurements at their offsets")
	}
	if first[0x30+0x78]&1 != 0 {
		t.Fatal("the emulated TD allows debugging")
	}
	if !bytes.Equal(first[:0x278], second[:0x278]) || bytes.Equal(first, second) {
		t.Fatal("two quotes for the same request must differ in their signature only")
	}
	if !bytes.Contains(first, []byte(Marker)) || !bytes.Contains(first[:0x30], []byte(TDXQEVendorID)) {
		t.Fatal("the quote does not carry the emulation markers")
	}
}
