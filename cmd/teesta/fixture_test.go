package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/ciutil"
	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
)

// commandFixture runs the CLI in a temporary directory with fake Docker,
// Packer and cosign executables that record how they were invoked.
type commandFixture struct {
	root      string
	packer    string
	packerLog string
	cosign    string
	cosignLog string
}

func newCommandFixture(t *testing.T) commandFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake Docker, Packer, and cosign commands use POSIX shell scripts")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	fixture := commandFixture{
		root:      root,
		packer:    filepath.Join(binDir, "packer"),
		packerLog: filepath.Join(root, "packer.log"),
		cosign:    filepath.Join(binDir, "cosign"),
		cosignLog: filepath.Join(root, "cosign.log"),
	}
	writeExecutable(t, filepath.Join(binDir, "docker"), "#!/bin/sh\nif [ \"$1\" = info ]; then echo 29.0.0; exit 0; fi\necho sha256:present\n")
	writeExecutable(t, fixture.packer, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then echo 'Packer v1.99.0'; exit 0; fi`,
		`printf '%s\n' "$*" >> "$TEESTA_PACKER_LOG"`,
		fakePackerOutputScript(),
		"exit 0",
	}, "\n"))
	writeExecutable(t, fixture.cosign, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then printf 'GitVersion: v` + ciutil.DefaultCosignVersion + `\n'; exit 0; fi`,
		`printf '%s|%s|%s|%s\n' "$TUF_ROOT" "${TUF_MIRROR-unset}" "${TUF_ROOT_JSON-unset}" "$*" >> "$TEESTA_COSIGN_LOG"`,
		`if [ "$1" = initialize ] && [ -n "$COSIGN_INITIALIZE_EXIT" ]; then exit "$COSIGN_INITIALIZE_EXIT"; fi`,
		`if [ "$1" = sign-blob ]; then`,
		`  while [ $# -gt 0 ]; do`,
		`    if [ "$1" = --bundle ]; then shift; printf 'cosign bundle\n' > "$1"; break; fi`,
		`    shift`,
		`  done`,
		"fi",
		`if [ "$1" = attest-blob ]; then`,
		`  bundle=; statement=`,
		`  while [ $# -gt 0 ]; do`,
		`    case "$1" in --bundle) shift; bundle=$1 ;; --statement) shift; statement=$1 ;; esac`,
		`    shift`,
		`  done`,
		`  payload=$(base64 -w0 "$statement")`,
		`  printf '{"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"%s","signatures":[]}}\n' "$payload" > "$bundle"`,
		"fi",
		"exit 0",
	}, "\n"))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TEESTA_PACKER_LOG", fixture.packerLog)
	t.Setenv("TEESTA_COSIGN_LOG", fixture.cosignLog)
	t.Setenv("TEESTA_SIGSTORE_INSTANCE", "")
	for _, name := range []string{"TUF_MIRROR", "TUF_ROOT_JSON"} {
		if value, set := os.LookupEnv(name); set {
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Setenv(name, value) })
		}
	}
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldDir); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	return fixture
}

func (fixture commandFixture) run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// outputDir creates a built output directory that sign and verify accept.
func (fixture commandFixture) outputDir(t *testing.T, signed bool) string {
	t.Helper()
	dir := filepath.Join(fixture.root, "out", "tdx")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	writeBuiltOutputFixture(t, dir, signed)
	return dir
}

func writeBuiltOutputFixture(t *testing.T, dir string, signed bool) {
	t.Helper()
	artifact := []byte("artifact")
	measurementData := []byte(`{"target":"tdx","family":"tdx","measurements":{}}` + "\n")
	artifactDigest := sha256.Sum256(artifact)
	manifestValue := map[string]any{
		"target": "tdx", "family": "tdx", "payload": map[string]string{"kind": "dir", "reference": "fixture"},
		"inputs": []any{}, "tools": map[string]string{"packer": "1.99.0"},
		"artifacts":    []map[string]any{{"name": "artifact.bin", "sha256": hex.EncodeToString(artifactDigest[:]), "size": len(artifact)}},
		"measurements": "measurements.json",
	}
	manifestData, err := json.MarshalIndent(manifestValue, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestData = append(manifestData, '\n')
	for name, data := range map[string][]byte{"artifact.bin": artifact, "measurements.json": measurementData, "manifest.json": manifestData} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	checksumLines := make([]string, 0, 3)
	for _, name := range []string{"artifact.bin", "measurements.json", "manifest.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(data)
		checksumLines = append(checksumLines, hex.EncodeToString(digest[:])+"  "+name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(checksumLines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := provenance.Create(dir, provenance.Options{TeestaVersion: "test"}); err != nil {
		t.Fatal(err)
	}
	if signed {
		if err := os.WriteFile(filepath.Join(dir, signing.BundleFilename), []byte("cosign bundle\n"), 0644); err != nil {
			t.Fatal(err)
		}
		statementData, err := os.ReadFile(filepath.Join(dir, provenance.StatementFilename))
		if err != nil {
			t.Fatal(err)
		}
		bundle := `{"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"` + base64.StdEncoding.EncodeToString(statementData) + `","signatures":[]}}` + "\n"
		if err := os.WriteFile(filepath.Join(dir, provenance.BundleFilename), []byte(bundle), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func fakePackerOutputScript() string {
	return strings.Join([]string{
		`if [ "$1" = build ]; then`,
		`  output_dir=; target=tdx; payload_source=; payload_ref=; payload_kind=dir; previous=`,
		`  for arg in "$@"; do`,
		`    case "$arg" in -var-file=*) varfile=${arg#-var-file=}; target=${varfile##*/}; target=${target%.pkrvars.hcl} ;; esac`,
		`    if [ "$previous" = -var ]; then case "$arg" in output_dir=*) output_dir=${arg#output_dir=} ;; payload_source=*) payload_source=${arg#payload_source=} ;; payload_ref=*) payload_ref=${arg#payload_ref=}; payload_ref=${payload_ref#\"}; payload_ref=${payload_ref%\"} ;; payload_kind=*) payload_kind=${arg#payload_kind=} ;; esac; fi`,
		`    previous=$arg`,
		`  done`,
		`  if [ -n "$output_dir" ]; then`,
		`    out="$output_dir/$target"; mkdir -p "$out"`,
		`    if [ -z "$payload_ref" ]; then payload_ref=${payload_source##*/}; fi`,
		`    printf 'artifact' > "$out/artifact.bin"`,
		`    printf '{"target":"%s","family":"fixture","measurements":{}}\n' "$target" > "$out/measurements.json"`,
		`    input='[]'`,
		`    if [ "$payload_kind" = binary ] && [ -f "$payload_source" ]; then payload_digest=$(sha256sum "$payload_source" | cut -d' ' -f1); input="[{\"name\":\"payload\",\"kind\":\"binary\",\"reference\":\"$payload_ref\",\"digest\":\"sha256:$payload_digest\"}]"; fi`,
		`    artifact_digest=$(sha256sum "$out/artifact.bin" | cut -d' ' -f1)`,
		`    printf '{"target":"%s","family":"fixture","payload":{"kind":"%s","reference":"%s"},"inputs":%s,"tools":{"packer":"1.99.0"},"artifacts":[{"name":"artifact.bin","sha256":"%s","size":8}],"measurements":"measurements.json"}\n' "$target" "$payload_kind" "$payload_ref" "$input" "$artifact_digest" > "$out/manifest.json"`,
		`    (cd "$out" && sha256sum artifact.bin measurements.json manifest.json > SHA256SUMS)`,
		`  fi`,
		`fi`,
	}, "\n")
}

func packerVarValue(t *testing.T, command, name string) string {
	t.Helper()
	arguments := strings.Fields(command)
	for index := 0; index+1 < len(arguments); index++ {
		if arguments[index] == "-var" && strings.HasPrefix(arguments[index+1], name+"=") {
			return strings.Trim(arguments[index+1][len(name)+1:], `"`)
		}
	}
	t.Fatalf("Packer command has no %s variable: %s", name, command)
	return ""
}

func writePayloadBundle(t *testing.T, path, identity, issuer string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityURL, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	issuerValue, err := asn1.Marshal(issuer)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: identity},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         []*url.URL{identityURL},
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1},
			Value: issuerValue,
		}},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	bundle := fmt.Sprintf(`{"verificationMaterial":{"certificate":{"rawBytes":%q}}}`, base64.StdEncoding.EncodeToString(certificate))
	if err := os.WriteFile(path, []byte(bundle), 0644); err != nil {
		t.Fatal(err)
	}
}

func (fixture commandFixture) packerCommands(t *testing.T) []string {
	t.Helper()
	return readLogLines(t, fixture.packerLog)
}

func (fixture commandFixture) cosignCommands(t *testing.T) []string {
	t.Helper()
	return readLogLines(t, fixture.cosignLog)
}

func readLogLines(t *testing.T, path string) []string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(contents)), "\n")
}

// packerBuild returns the arguments of the single image build Packer ran.
func (fixture commandFixture) packerBuild(t *testing.T) string {
	t.Helper()
	var builds []string
	for _, command := range fixture.packerCommands(t) {
		if strings.HasPrefix(command, "build ") {
			builds = append(builds, command)
		}
	}
	if len(builds) != 1 {
		t.Fatalf("Packer ran %d builds, want 1: %q", len(builds), builds)
	}
	return builds[0]
}
