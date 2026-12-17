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
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp"
)

// The chain needs two 4096-bit RSA keys, so the tests share one.
var (
	sharedOnce  sync.Once
	sharedDir   string
	sharedChain *SNPChain
	sharedErr   error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedDir != "" {
		_ = os.RemoveAll(sharedDir)
	}
	os.Exit(code)
}

func testChain(t *testing.T) (*SNPChain, string) {
	t.Helper()
	sharedOnce.Do(func() {
		sharedDir, sharedErr = os.MkdirTemp("", "teesta-emulate-test-")
		if sharedErr == nil {
			sharedChain, sharedErr = LoadOrCreateSNPChain(filepath.Join(sharedDir, "sev-snp"), time.Now())
		}
	})
	if sharedErr != nil {
		t.Fatal(sharedErr)
	}
	return sharedChain, filepath.Join(sharedDir, "sev-snp")
}

func testRequest() attest.Request {
	return attest.Request{
		Nonce:    bytes.Repeat([]byte{0x31}, 32),
		KeyHash:  bytes.Repeat([]byte{0x32}, attest.KeyHashSize),
		UserData: []byte("emulate"),
	}
}

func emulatedEvidence(t *testing.T, chain *SNPChain, measurement []byte, request attest.Request) attest.Evidence {
	t.Helper()
	var keyHash [attest.KeyHashSize]byte
	copy(keyHash[:], request.KeyHash)
	report, err := chain.SignReport(measurement, attest.Binding(keyHash, request.Nonce, request.UserData))
	if err != nil {
		t.Fatal(err)
	}
	return attest.Evidence{Version: attest.EvidenceVersion, TEE: sevsnp.TEE, Nonce: request.Nonce, KeyHash: request.KeyHash, UserData: request.UserData, Report: report}
}

func TestChainIsPersistentAndMarkedTestOnly(t *testing.T) {
	chain, dir := testChain(t)
	for _, certificate := range []struct{ name, commonName string }{
		{chain.ARK.Subject.String(), "ARK-Milan"}, {chain.ASK.Subject.String(), "SEV-Milan"}, {chain.VCEK.Subject.String(), "SEV-VCEK"},
	} {
		if !strings.Contains(certificate.name, "SERIALNUMBER="+Marker) || !strings.Contains(certificate.name, "CN="+certificate.commonName) {
			t.Errorf("subject %q is not marked or misnamed", certificate.name)
		}
	}
	for name, mode := range map[string]os.FileMode{"vcek.key": 0600, "chain.pem": 0644, "root.pem": 0644} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v, want mode %04o", name, info, err, mode)
		}
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
		t.Errorf("chain directory: %v, %v", info, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Errorf("chain directory holds %d files, want 3 (no ARK or ASK key)", len(entries))
	}
	root, err := os.ReadFile(chain.Root)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(root), "BEGIN CERTIFICATE") != 2 || strings.Contains(string(root), "PRIVATE") {
		t.Fatalf("emulation root:\n%s", root)
	}

	again, err := LoadOrCreateSNPChain(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !again.VCEK.Equal(chain.VCEK) || !again.ARK.Equal(chain.ARK) || again.ChipID() != chain.ChipID() {
		t.Fatal("loading the directory again gave another chain")
	}
}

func TestChainRejectsDamagedDirectories(t *testing.T) {
	_, dir := testChain(t)
	copyChain := func(t *testing.T) string {
		t.Helper()
		target := t.TempDir()
		for _, name := range []string{"vcek.key", "chain.pem", "root.pem"} {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			mode := os.FileMode(0644)
			if name == "vcek.key" {
				mode = 0600
			}
			if err := os.WriteFile(filepath.Join(target, name), data, mode); err != nil {
				t.Fatal(err)
			}
		}
		return target
	}
	for name, item := range map[string]struct {
		damage func(t *testing.T, dir string)
		now    time.Time
		want   string
	}{
		"key readable by others": {func(t *testing.T, dir string) {
			if err := os.Chmod(filepath.Join(dir, "vcek.key"), 0644); err != nil {
				t.Fatal(err)
			}
		}, time.Now(), "accessible to other users"},
		"missing key": {func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "vcek.key")); err != nil {
				t.Fatal(err)
			}
		}, time.Now(), "read the VCEK key"},
		"key of another chain": {func(t *testing.T, dir string) {
			other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := x509.MarshalPKCS8PrivateKey(other)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "vcek.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0600); err != nil {
				t.Fatal(err)
			}
		}, time.Now(), "does not belong to the certificate"},
		"truncated chain": {func(t *testing.T, dir string) {
			root, err := os.ReadFile(filepath.Join(dir, "root.pem"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "chain.pem"), root, 0644); err != nil {
				t.Fatal(err)
			}
		}, time.Now(), "holds 2 certificates"},
		"expired": {func(*testing.T, string) {}, time.Now().Add(11 * 365 * 24 * time.Hour), "expired on"},
	} {
		t.Run(name, func(t *testing.T) {
			damaged := copyChain(t)
			item.damage(t, damaged)
			if _, err := LoadOrCreateSNPChain(damaged, item.now); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}
}

func TestEmulatedReportVerifiesUnderItsRootOnly(t *testing.T) {
	if _, exists := attest.AppraiserFor(sevsnp.TEE); !exists {
		if err := attest.RegisterAppraiser(sevsnp.NewAppraiser()); err != nil {
			t.Fatal(err)
		}
	}
	chain, _ := testChain(t)
	root, err := os.ReadFile(chain.Root)
	if err != nil {
		t.Fatal(err)
	}
	measurement := bytes.Repeat([]byte{0xa7}, 48)
	request := testRequest()
	evidence := emulatedEvidence(t, chain, measurement, request)
	expected := attest.MeasurementFile{Target: "sev-snp", Family: "sev", Measurements: map[string]attest.Measurement{
		"LAUNCH_DIGEST": {Status: "computed", Algorithm: "sha384", Value: hex.EncodeToString(measurement)},
	}}

	verdict := attest.Verify(context.Background(), evidence, expected, request.Nonce, attest.Options{EmulationRoot: root, KeyHash: request.KeyHash, MinimumTCB: "0x0a04000000000302"})
	if !verdict.Passed() || verdict.Rooted != attest.RootedEmulation || verdict.KeyType != "VCEK" || verdict.Debug {
		t.Fatalf("verdict under the emulation root:\n%s", verdict.Text())
	}
	if len(verdict.Chain) != 3 || !strings.Contains(verdict.Chain[2].Subject, Marker) {
		t.Fatalf("chain of the verdict = %#v", verdict.Chain)
	}
	if verdict.TCB["reported"] != "0x0a04000000000302" {
		t.Fatalf("TCB = %#v", verdict.TCB)
	}

	// Without the emulation root the chain is checked against AMD's roots.
	hardware := attest.Verify(context.Background(), evidence, expected, request.Nonce, attest.Options{CollateralDir: t.TempDir()})
	if hardware.Passed() || hardware.Rooted != attest.RootedUnsigned || !strings.Contains(hardware.Text(), "vendor-chain: fail") {
		t.Fatalf("emulated evidence without the emulation root:\n%s", hardware.Text())
	}

	replayed := attest.Verify(context.Background(), evidence, expected, bytes.Repeat([]byte{9}, 32), attest.Options{EmulationRoot: root})
	if replayed.Passed() {
		t.Fatal("emulated evidence passed for another nonce")
	}
	modified := evidence
	modified.Report = append([]byte(nil), evidence.Report...)
	modified.Report[0x90] ^= 1
	if attest.Verify(context.Background(), modified, expected, request.Nonce, attest.Options{EmulationRoot: root}).Passed() {
		t.Fatal("a modified emulated report passed")
	}
	expected.Measurements["LAUNCH_DIGEST"] = attest.Measurement{Status: "computed", Value: strings.Repeat("00", 48)}
	if other := attest.Verify(context.Background(), evidence, expected, request.Nonce, attest.Options{EmulationRoot: root}); other.Passed() || !strings.Contains(other.Text(), "LAUNCH_DIGEST: mismatch") {
		t.Fatalf("emulated evidence against another build:\n%s", other.Text())
	}

	if _, err := chain.SignReport([]byte{1, 2, 3}, [64]byte{}); err == nil {
		t.Fatal("a 3-byte measurement was signed")
	}
}

func TestSignerServesTheEmulatorPortProtocol(t *testing.T) {
	chain, _ := testChain(t)
	measurement := strings.Repeat("5c", 48)
	signer, err := NewSNPSigner(chain, measurement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSNPSigner(chain, "not hex"); err == nil {
		t.Fatal("a signer was created for a malformed launch digest")
	}
	if _, err := NewSNPSigner(chain, "abcd"); err == nil {
		t.Fatal("a signer was created for a short launch digest")
	}

	socket := filepath.Join(t.TempDir(), "emulator.sock")
	listener, err := Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(socket); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("socket: %v, %v", info, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		signer.Serve(ctx, listener)
		close(served)
	}()

	connection, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	exchange := func(request attest.EmulatorRequest) attest.EmulatorResponse {
		t.Helper()
		if err := attest.WriteEmulatorMessage(connection, request); err != nil {
			t.Fatal(err)
		}
		var response attest.EmulatorResponse
		if err := attest.ReadEmulatorMessage(connection, &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	binding := bytes.Repeat([]byte{0x44}, 64)
	response := exchange(attest.EmulatorRequest{TEE: "sev-snp", ReportData: binding})
	if response.Error != "" || !bytes.Equal(response.Report[0x50:0x90], binding) || hex.EncodeToString(response.Report[0x90:0xC0]) != measurement {
		t.Fatalf("response = %q, report data %x", response.Error, response.Report[0x50:0x90])
	}
	// The same connection answers further requests, and refuses what the
	// emulator does not sign.
	if response := exchange(attest.EmulatorRequest{TEE: "tdx", ReportData: binding}); !strings.Contains(response.Error, `signs sev-snp evidence, not "tdx"`) || len(response.Report) != 0 {
		t.Fatalf("response for another TEE = %#v", response)
	}
	if response := exchange(attest.EmulatorRequest{TEE: "sev-snp", ReportData: []byte{1}}); !strings.Contains(response.Error, "64 bytes") {
		t.Fatalf("response for short report data = %#v", response)
	}
	if response := exchange(attest.EmulatorRequest{TEE: "sev-snp", ReportData: binding}); response.Error != "" {
		t.Fatalf("second report: %s", response.Error)
	}
	if signer.Reports() != 2 {
		t.Fatalf("signer issued %d reports, want 2", signer.Reports())
	}

	cancel()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("the signer did not stop with its context")
	}
	if _, err := net.Dial("unix", socket); err == nil {
		t.Fatal("the emulator socket still accepts connections")
	}
}
