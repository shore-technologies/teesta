package main

import (
	"debug/elf"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp/sevsnptest"
	"github.com/shore-technologies/teesta/internal/pipeline/pipelinetest"
)

func TestListShowsTheServicesOfATarget(t *testing.T) {
	code, stdout, stderr := runCLI("list")
	if code != 0 {
		t.Fatalf("list returned %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "cvm            cvm  services: aws-ec2 aws-snp gcp-tdx gcp-snp azure-snp azure-tdx\n") {
		t.Fatalf("list does not show the services of cvm:\n%s", stdout)
	}
	if !strings.Contains(stdout, "sev-snp        sev\n") {
		t.Fatalf("a target without services gained a column:\n%s", stdout)
	}
}

func TestBuildSelectsServices(t *testing.T) {
	fixture := newCommandFixture(t)
	tool := pipelinetest.WriteELF(t, filepath.Join(fixture.root, "teesta-linux-amd64"), elf.EM_X86_64, false)
	base := []string{"--guest-tool", tool, "--packer", fixture.packer, "--builder-image", "custom:latest"}
	code, stdout, stderr := fixture.run(append([]string{"build", "cvm", "--service", "azure-snp", "--service", "aws-ec2"}, base...)...)
	if code != 0 {
		t.Fatalf("build returned %d: %s%s", code, stdout, stderr)
	}
	// The order of the target, whatever the order of the options.
	if build := fixture.packerBuild(t); !strings.Contains(build, `"services" = "aws-ec2,azure-snp"`) {
		t.Fatalf("the build does not carry the selected services: %s", build)
	}
	before := len(fixture.packerCommands(t))
	for name, item := range map[string]struct {
		args []string
		want string
	}{
		"unknown service":         {[]string{"build", "cvm", "--service", "nope"}, `target cvm has no service "nope"; its services are: aws-ec2`},
		"service given twice":     {[]string{"build", "cvm", "--service", "aws-ec2", "--service", "aws-ec2"}, "more than once"},
		"service and setting":     {[]string{"build", "cvm", "--service", "aws-ec2", "--setting", "services=aws-snp"}, "cannot be combined with --setting services"},
		"target without services": {[]string{"build", "sev-snp", "--service", "aws-ec2"}, "target sev-snp has no services"},
	} {
		code, _, stderr := fixture.run(append(item.args, base...)...)
		if code != 2 || !strings.Contains(stderr, item.want) {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
	if code, _, stderr := fixture.run("builder", "cvm", "--service", "aws-ec2", "--packer", fixture.packer); code != 2 || !strings.Contains(stderr, "--service is only valid for build") {
		t.Errorf("builder --service returned %d: %s", code, stderr)
	}
	if after := len(fixture.packerCommands(t)); after != before {
		t.Fatalf("usage errors ran Packer %d times", after-before)
	}
}

const cvmServices = `{"version":1,"disk":"disk.raw","uki":"guest.efi","services":{
 "aws-ec2":{"evidence":"nitrotpm","imageLink":"measured","measurements":["aws-ec2.PCR4","aws-ec2.PCR12"],"dependsOn":["AWS Nitro"]},
 "aws-snp":{"evidence":"sev-snp","imageLink":"none","measurements":["aws-snp.MEASUREMENT"],"dependsOn":["AMD","AWS firmware"]},
 "lab-snp":{"evidence":"sev-snp","imageLink":"measured","measurements":["lab-snp.LAUNCH_DIGEST"],"dependsOn":["AMD","a lab host"]}}}`

func TestVerifyTakesTheEvidenceOfOneService(t *testing.T) {
	commands := newCommandFixture(t)
	fixture := newAttestFixture(t, sevsnptest.Options{})
	digest := hex.EncodeToString(fixture.Measurement)
	measurements := `{"aws-ec2.PCR4":{"status":"computed","algorithm":"sha384","value":"` + strings.Repeat("11", 48) + `","method":"fixture"},` +
		`"aws-ec2.PCR12":{"status":"computed","algorithm":"sha384","value":"` + strings.Repeat("00", 48) + `","method":"fixture"},` +
		`"aws-snp.MEASUREMENT":{"status":"not-computed","reason":"the firmware of AWS"},` +
		`"lab-snp.LAUNCH_DIGEST":{"status":"computed","algorithm":"sha384","value":"` + digest + `","method":"fixture"}}`
	dir := filepath.Join(commands.root, "out", "cvm")
	writeSignedOutputWithFiles(t, dir, "cvm", "cvm", measurements, map[string]string{attest.ServicesFilename: cvmServices})
	plain := filepath.Join(commands.root, "out", "sev-snp")
	writeSignedOutput(t, plain, "sev-snp", "sev", `{"LAUNCH_DIGEST":{"status":"computed","algorithm":"sha384","value":"`+digest+`","method":"fixture"}}`)
	identity := []string{"--cosign", commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
	evidence := []string{"--evidence", fixture.evidence, "--nonce", fixture.nonce, "--emulation-root", fixture.root}
	verify := func(output string, extra ...string) (int, string, string) {
		return commands.run(append(append([]string{"verify", output}, identity...), extra...)...)
	}

	result := filepath.Join(commands.root, "verdict.json")
	code, stdout, stderr := verify(dir, append(evidence, "--service", "lab-snp", "--result", result)...)
	if code != 0 {
		t.Fatalf("verify --service returned %d:\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"service: lab-snp (image link: measured)", "measurement lab-snp.LAUNCH_DIGEST: match", "measurements: pass (1 of 1 measurements compared, all match)",
		"runtime: pass (NOT rooted in hardware: emulation)", "Verified lab-snp evidence against " + dir,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output does not contain %q:\n%s", want, stdout)
		}
	}
	// The measurements of the other services are no part of the verdict.
	if strings.Contains(stdout, "aws-ec2.PCR4") || strings.Contains(stdout, "aws-snp.MEASUREMENT") {
		t.Errorf("the verdict lists measurements of other services:\n%s", stdout)
	}
	data, err := os.ReadFile(result)
	if err != nil || !strings.Contains(string(data), `"service": "lab-snp"`) || !strings.Contains(string(data), `"imageLink": "measured"`) || !strings.Contains(string(data), `"dependsOn"`) {
		t.Fatalf("verdict file: %v\n%s", err, data)
	}

	for name, item := range map[string]struct {
		args []string
		want string
	}{
		"service without an image link": {append(evidence, "--service", "aws-snp"), "image-link: fail"},
		"evidence of another service":   {append(evidence, "--service", "aws-ec2"), "service aws-ec2 issues nitrotpm evidence, got sev-snp"},
		"reference of another service":  {append(evidence, "--service", "lab-snp", "--reference", "aws-snp.MEASUREMENT="+digest), "is not a measurement of service lab-snp"},
	} {
		code, stdout, stderr := verify(dir, item.args...)
		if code != 1 || !strings.Contains(stdout, item.want) || !strings.Contains(stdout, "runtime: fail") {
			t.Errorf("%s returned %d:\n%s%s", name, code, stdout, stderr)
		}
	}
	if _, stdout, _ := verify(dir, append(evidence, "--service", "aws-snp")...); !strings.Contains(stdout, "teesta attest inspect") {
		t.Errorf("the refusal does not point to the platform appraisal:\n%s", stdout)
	}

	before := len(commands.cosignCommands(t))
	for name, item := range map[string]struct {
		output string
		args   []string
		want   string
	}{
		"no service for an output with services": {dir, evidence, "pass --service NAME to say whose evidence this is: aws-ec2, aws-snp, lab-snp"},
		"unknown service":                        {dir, append(evidence, "--service", "gcp-tdx"), `has no service "gcp-tdx"; its services are: aws-ec2, aws-snp, lab-snp`},
		"service for an output without services": {plain, append(evidence, "--service", "aws-ec2"), "has no services.json"},
		"service without evidence":               {dir, []string{"--service", "lab-snp"}, "apply to --evidence FILE"},
	} {
		code, _, stderr := verify(item.output, item.args...)
		if code != 2 || !strings.Contains(stderr, item.want) {
			t.Errorf("%s returned %d: %s", name, code, stderr)
		}
	}
	if after := len(commands.cosignCommands(t)); after != before {
		t.Fatalf("usage errors ran cosign %d times", after-before)
	}
	// Without evidence the build chain of the output verifies as before.
	if code, stdout, stderr := verify(dir); code != 0 || strings.Contains(stdout, "runtime:") {
		t.Fatalf("verify without evidence returned %d:\n%s%s", code, stdout, stderr)
	}

	// The profiles are covered by the checksums: a changed profile fails the
	// build chain before any evidence is looked at.
	relaxed := strings.Replace(cvmServices, `"aws-snp":{"evidence":"sev-snp","imageLink":"none","measurements":["aws-snp.MEASUREMENT"]`, `"aws-snp":{"evidence":"sev-snp","imageLink":"measured","measurements":["aws-snp.MEASUREMENT"]`, 1)
	if relaxed == cvmServices {
		t.Fatal("the fixture was not changed")
	}
	if err := os.WriteFile(filepath.Join(dir, attest.ServicesFilename), []byte(relaxed), 0644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = verify(dir, append(evidence, "--service", "aws-snp", "--reference", "aws-snp.MEASUREMENT="+digest)...)
	if code != 1 || !strings.Contains(stderr, "digest mismatch") || strings.Contains(stdout, "vendor-chain") {
		t.Fatalf("verify with a modified services.json returned %d:\n%s%s", code, stdout, stderr)
	}
}

// newDiskFixture is a signed output that boots from a disk image, with the
// stand-in QEMU selected.
func newDiskFixture(t *testing.T) guestFixture {
	t.Helper()
	fixture := newGuestFixture(t, "")
	fixture.dir = filepath.Join(fixture.commands.root, "out", "cvm")
	writeSignedOutputWithFiles(t, fixture.dir, "cvm", "cvm", `{"aws-snp.MEASUREMENT":{"status":"not-computed","reason":"the firmware of AWS"}}`, map[string]string{
		"disk.raw":              "disk",
		"firmware.fd":           "firmware",
		"launch.json":           `{"boot":"disk","disk":"disk.raw","firmware":"firmware.fd","vcpus":1,"version":1}`,
		attest.ServicesFilename: cvmServices,
	})
	fixture.base[0] = fixture.dir
	return fixture
}

func TestEmulateBootsADiskImageForPlatformInspectionOnly(t *testing.T) {
	fixture := newDiskFixture(t)
	stubKVM(t, true)
	nonce := strings.Repeat("d4", 32)
	evidencePath := filepath.Join(fixture.commands.root, "evidence.json")
	root := filepath.Join(fixture.tools, "emulation", "sev-snp", "root.pem")
	code, stdout, stderr := fixture.run("emulate", "--nonce", nonce, "--evidence-out", evidencePath)
	if code != 0 {
		t.Fatalf("emulate returned %d:\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{"Booting the disk of " + fixture.dir + " under QEMU 9.9.0 with KVM", "launch digest of zeros", "inspected at platform level only"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not contain %q:\n%s", want, stderr)
		}
	}
	if !strings.Contains(stdout, "Inspect it at platform level; it states no measurement of this image:") ||
		!strings.Contains(stdout, "teesta attest inspect "+evidencePath+" --nonce "+nonce+" --emulation-root "+root+"\n") ||
		strings.Contains(stdout, "teesta verify") {
		t.Fatalf("stdout of the emulation:\n%s", stdout)
	}
	args, err := os.ReadFile(fixture.qemuArgs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"-bios\n" + filepath.Join(fixture.dir, "firmware.fd") + "\n",
		"file=" + filepath.Join(fixture.dir, "disk.raw") + ",format=raw,if=none,id=teesta-boot,readonly=on\n",
		"virtio-blk-pci,drive=teesta-boot,bootindex=0\n", "name=teesta.emulator\n", ",id=teesta-request,readonly=on\n",
	} {
		if !strings.Contains(string(args), want) {
			t.Errorf("QEMU arguments do not contain %q:\n%s", want, args)
		}
	}
	if strings.Contains(string(args), "-kernel") {
		t.Fatalf("a disk image was booted as a kernel:\n%s", args)
	}

	code, stdout, stderr = runCLI("attest", "inspect", evidencePath, "--nonce", nonce, "--emulation-root", root)
	if code != 0 || !strings.Contains(stdout, "measurement LAUNCH_DIGEST: not-compared (reported "+strings.Repeat("00", 48)+")") || !strings.Contains(stdout, "image: not checked") {
		t.Fatalf("inspect of the evidence returned %d:\n%s%s", code, stdout, stderr)
	}
	// The services that issue SEV-SNP evidence have no image link, so the
	// emulated evidence cannot pass as a verdict on the image.
	identity := []string{"--cosign", fixture.commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
	code, stdout, _ = fixture.commands.run(append([]string{"verify", fixture.dir, "--evidence", evidencePath, "--nonce", nonce, "--emulation-root", root, "--service", "aws-snp"}, identity...)...)
	if code != 1 || !strings.Contains(stdout, "image-link: fail") {
		t.Fatalf("verify of emulated disk evidence returned %d:\n%s", code, stdout)
	}
}

func TestLaunchRefusesADiskImage(t *testing.T) {
	fixture := newDiskFixture(t)
	stubSEVSNPHost(t, "Y")
	stubKVM(t, true)
	t.Setenv("TEESTA_TEST_QEMU_OBJECTS", "sev-snp-guest")
	code, _, stderr := fixture.run("launch")
	if code != 1 || !strings.Contains(stderr, "is a disk image for services that boot it with their own firmware") ||
		!strings.Contains(stderr, "`teesta emulate "+fixture.dir+"`") || fixture.qemuStarted() {
		t.Fatalf("launch of a disk image returned %d, QEMU started %t: %s", code, fixture.qemuStarted(), stderr)
	}
}
