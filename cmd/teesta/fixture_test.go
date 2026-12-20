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

	"github.com/shore-technologies/teesta/internal/hosttools"
	"github.com/shore-technologies/teesta/internal/provenance"
	"github.com/shore-technologies/teesta/internal/signing"
	"github.com/shore-technologies/teesta/internal/workdir"
)

// commandFixture runs the CLI in a temporary directory with fake Docker,
// Packer and cosign executables that record how they were invoked.
type commandFixture struct {
	root string
	// cache is the directory of the working files of the CLI, which
	// TEESTA_CACHE_DIR names. A command creates it.
	cache     string
	packer    string
	packerLog string
	cosign    string
	cosignLog string
	dockerLog string
	// registry lists what the stand-in Docker daemon can pull, as lines of
	// "REFERENCE DIGEST", once publish has been called.
	registry string
	// images lists the images of the stand-in Docker daemon, one name per
	// line, once useImageStore has been called. Until then the daemon has
	// every image that a command asks for.
	images string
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
	// The payload that the build tests name: a directory.
	if err := os.Mkdir(filepath.Join(root, "payload"), 0755); err != nil {
		t.Fatal(err)
	}
	fixture := commandFixture{
		root:      root,
		cache:     filepath.Join(root, "cache"),
		packer:    filepath.Join(binDir, "packer"),
		packerLog: filepath.Join(root, "packer.log"),
		cosign:    filepath.Join(binDir, "cosign"),
		cosignLog: filepath.Join(root, "cosign.log"),
		dockerLog: filepath.Join(root, "docker.log"),
		images:    filepath.Join(root, "docker-images"),
		registry:  filepath.Join(root, "docker-registry"),
	}
	writeExecutable(t, filepath.Join(binDir, "docker"), strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = info ]; then echo 29.0.0; exit 0; fi`,
		`printf '%s\n' "$*" >> "$TEESTA_DOCKER_LOG"`,
		`for image in "$@"; do :; done`,
		`if [ -n "${TEESTA_DOCKER_IMAGES-}" ]; then`,
		// The registry of the stand-in: lines of "REFERENCE DIGEST".
		`  registry=${TEESTA_DOCKER_REGISTRY:-/dev/null}`,
		`  case "$1 $2" in`,
		`  "pull $image")`,
		`    digest=$(awk -v ref="$image" '$1 == ref { print $2 }' "$registry")`,
		`    if [ -z "$digest" ]; then printf 'Error response from daemon: manifest for %s not found: manifest unknown\n' "$image" >&2; exit 1; fi`,
		`    printf '%s\n%s@%s\n' "$image" "${image%:*}" "$digest" >> "$TEESTA_DOCKER_IMAGES"`,
		`    printf 'Status: Downloaded newer image for %s\n' "$image"; exit 0 ;;`,
		`  "image inspect")`,
		`    if ! grep -qxF -- "$image" "$TEESTA_DOCKER_IMAGES"; then printf 'Error response from daemon: No such image: %s\n' "$image" >&2; exit 1; fi`,
		`    case "$*" in`,
		`    *RepoDigests*)`,
		`      digest=$(awk -v ref="$image" '$1 == ref { print $2 }' "$registry")`,
		`      if [ -n "$digest" ]; then printf '["%s@%s"]\n' "${image%:*}" "$digest"; else echo '[]'; fi ;;`,
		`    *) printf 'sha256:%s\n' "$(printf '%s' "$image" | sha256sum | cut -d' ' -f1)" ;;`,
		`    esac`,
		`    exit 0 ;;`,
		`  "image rm")`,
		`    grep -vxF -- "$image" "$TEESTA_DOCKER_IMAGES" > "$TEESTA_DOCKER_IMAGES.next"; mv "$TEESTA_DOCKER_IMAGES.next" "$TEESTA_DOCKER_IMAGES"`,
		`    printf 'Untagged: %s\n' "$image"; exit 0 ;;`,
		`  esac`,
		`fi`,
		`echo sha256:0000000000000000000000000000000000000000000000000000000000000000`,
	}, "\n"))
	writeExecutable(t, fixture.packer, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then echo 'Packer v1.99.0'; exit 0; fi`,
		`printf '%s\n' "$*" >> "$TEESTA_PACKER_LOG"`,
		fakePackerOutputScript(),
		"exit 0",
	}, "\n"))
	writeExecutable(t, fixture.cosign, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then printf 'GitVersion: v` + hosttools.DefaultCosignVersion + `\n'; exit 0; fi`,
		`printf '%s|%s|%s|%s\n' "$TUF_ROOT" "${TUF_MIRROR-unset}" "${TUF_ROOT_JSON-unset}" "$*" >> "$TEESTA_COSIGN_LOG"`,
		`if [ "$1" = initialize ] && [ -n "$COSIGN_INITIALIZE_EXIT" ]; then exit "$COSIGN_INITIALIZE_EXIT"; fi`,
		`command=$1`,
		`if { [ "$command" = verify-blob ] || [ "$command" = verify ]; } && [ -n "${TEESTA_TEST_EXPECTED_IDENTITY-}" ]; then`,
		`  expected=$TEESTA_TEST_EXPECTED_IDENTITY; identity=`,
		`  while [ $# -gt 0 ]; do if [ "$1" = --certificate-identity ]; then shift; identity=${1-}; fi; shift; done`,
		`  if [ "$identity" != "$expected" ]; then exit 23; fi`,
		`fi`,
		`if [ "$command" = verify-blob ] && [ -n "${TEESTA_TEST_MUTATE_PAYLOAD-}" ]; then printf 'mutated by cosign test\n' > "$TEESTA_TEST_MUTATE_PAYLOAD"; fi`,
		`if [ "$1" = sign-blob ] || [ "$1" = sign ]; then`,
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
	t.Setenv(workdir.EnvVar, fixture.cache)
	t.Setenv("TEESTA_PACKER_LOG", fixture.packerLog)
	t.Setenv("TEESTA_COSIGN_LOG", fixture.cosignLog)
	t.Setenv("TEESTA_DOCKER_LOG", fixture.dockerLog)
	t.Setenv("TEESTA_DOCKER_IMAGES", "")
	t.Setenv("TEESTA_DOCKER_REGISTRY", "")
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

// useCacheDir gives a test a cache directory of its own, which no command has
// created yet, and returns it.
func useCacheDir(t *testing.T) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "cache")
	t.Setenv(workdir.EnvVar, directory)
	return directory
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
	measurementData := []byte(`{"target":"tdx","measurements":{}}` + "\n")
	artifactDigest := sha256.Sum256(artifact)
	manifestValue := map[string]any{
		"target": "tdx", "payload": map[string]string{"kind": "dir", "reference": "fixture"},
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

// useImageStore gives the stand-in Docker daemon a list of images: it has
// the named ones and those that the stand-in Packer tags when it runs the
// builder template.
func (fixture commandFixture) useImageStore(t *testing.T, images ...string) {
	t.Helper()
	contents := ""
	for _, image := range images {
		contents += image + "\n"
	}
	if err := os.WriteFile(fixture.images, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEESTA_DOCKER_IMAGES", fixture.images)
}

// publish puts an image into the registry of the stand-in Docker daemon and
// returns its digest.
func (fixture commandFixture) publish(t *testing.T, reference string) string {
	t.Helper()
	sum := sha256.Sum256([]byte("registry " + reference))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	file, err := os.OpenFile(fixture.registry, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(file, "%s %s\n", reference, digest); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEESTA_DOCKER_REGISTRY", fixture.registry)
	return digest
}

// dockerCommands returns what the stand-in Docker daemon was asked.
func (fixture commandFixture) dockerCommands(t *testing.T) []string {
	t.Helper()
	return readLogLines(t, fixture.dockerLog)
}

// hasImage reports whether the stand-in Docker daemon has an image.
func (fixture commandFixture) hasImage(t *testing.T, image string) bool {
	t.Helper()
	for _, line := range readLogLines(t, fixture.images) {
		if line == image {
			return true
		}
	}
	return false
}

// builderRuns returns the runs of the builder template, in order.
func (fixture commandFixture) builderRuns(t *testing.T) []string {
	t.Helper()
	var runs []string
	for _, command := range fixture.packerCommands(t) {
		if strings.HasPrefix(command, "build ") && strings.HasSuffix(command, "/images/builder") {
			runs = append(runs, command)
		}
	}
	return runs
}

func fakePackerOutputScript() string {
	return strings.Join([]string{
		// A run of the builder template tags an image of the stand-in Docker
		// daemon.
		`if [ "$1" = build ] && [ -n "${TEESTA_DOCKER_IMAGES-}" ]; then`,
		`  for template in "$@"; do :; done`,
		`  case "$template" in */images/builder)`,
		`    builder_target=; builder_tag=; previous=`,
		`    for arg in "$@"; do`,
		`      case "$arg" in -var-file=*) builder_target=${arg#-var-file=}; builder_target=${builder_target%/*}; builder_target=${builder_target##*/} ;; esac`,
		`      if [ "$previous" = -var ]; then case "$arg" in image_tag=*) builder_tag=${arg#image_tag=} ;; esac; fi`,
		`      previous=$arg`,
		`    done`,
		`    printf 'tee-builder-%s:%s\n' "$builder_target" "$builder_tag" >> "$TEESTA_DOCKER_IMAGES" ;;`,
		`  esac`,
		`fi`,
		`if [ "$1" = build ]; then`,
		`  output_dir=; target=tdx; pipeline=; payload_source=; payload_ref=; payload_kind=dir; previous=`,
		`  for arg in "$@"; do`,
		`    case "$arg" in -var-file=*) varfile=${arg#-var-file=}; target=${varfile##*/}; target=${target%.pkrvars.hcl}; if [ "$target" = target ]; then target=${varfile%/*}; target=${target##*/}; fi ;; esac`,
		`    if [ "$previous" = -var ]; then case "$arg" in output_dir=*) output_dir=${arg#output_dir=} ;; pipeline=*) pipeline=${arg#pipeline=} ;; payload_source=*) payload_source=${arg#payload_source=} ;; payload_ref=*) payload_ref=${arg#payload_ref=}; payload_ref=${payload_ref#\"}; payload_ref=${payload_ref%\"} ;; payload_kind=*) payload_kind=${arg#payload_kind=} ;; esac; fi`,
		`    previous=$arg`,
		`  done`,
		`  if [ -n "$output_dir" ]; then`,
		`    out="$output_dir/$target"; mkdir -p "$out"`,
		`    if [ -z "$payload_ref" ]; then payload_ref=${payload_source##*/}; fi`,
		`    printf 'artifact' > "$out/artifact.bin"`,
		`    record=; if [ -n "$pipeline" ] && [ "$pipeline" != "$target" ]; then record="\"pipeline\":\"$pipeline\","; fi`,
		`    printf '{"target":"%s",%s"measurements":{}}\n' "$target" "$record" > "$out/measurements.json"`,
		`    input='[]'`,
		`    if [ "$payload_kind" = binary ] && [ -f "$payload_source" ]; then payload_digest=$(sha256sum "$payload_source" | cut -d' ' -f1); input="[{\"name\":\"payload\",\"kind\":\"binary\",\"reference\":\"$payload_ref\",\"digest\":\"sha256:$payload_digest\"}]"; fi`,
		`    if [ "$payload_kind" = dir ] && [ -d "$payload_source" ]; then payload_digest=$(cd "$payload_source" && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1); input="[{\"name\":\"payload\",\"kind\":\"tree\",\"reference\":\"$payload_ref\",\"digest\":\"sha256:$payload_digest\"}]"; fi`,
		`    artifact_digest=$(sha256sum "$out/artifact.bin" | cut -d' ' -f1)`,
		`    printf '{"target":"%s",%s"payload":{"kind":"%s","reference":"%s"},"inputs":%s,"tools":{"packer":"1.99.0"},"artifacts":[{"name":"artifact.bin","sha256":"%s","size":8}],"measurements":"measurements.json"}\n' "$target" "$record" "$payload_kind" "$payload_ref" "$input" "$artifact_digest" > "$out/manifest.json"`,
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
		if strings.HasPrefix(command, "build ") && !strings.HasSuffix(command, "/images/builder") {
			builds = append(builds, command)
		}
	}
	if len(builds) != 1 {
		t.Fatalf("Packer ran %d builds, want 1: %q", len(builds), builds)
	}
	return builds[0]
}

// runCLI runs the CLI with the arguments and returns its exit status and
// what it wrote.
func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}
