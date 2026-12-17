package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp/sevsnptest"
)

// The test binary stands in for QEMU when TEESTA_TEST_QEMU names a mode, so
// that `emulate` and `launch` run their real code, including the emulator
// port, without a virtual machine.
func TestMain(m *testing.M) {
	if mode := os.Getenv("TEESTA_TEST_QEMU"); mode != "" {
		os.Exit(standInQEMU(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func standInQEMU(mode string, args []string) int {
	if len(args) == 1 && args[0] == "-version" {
		fmt.Println("QEMU emulator version 9.9.0 (stand-in)")
		return 0
	}
	if len(args) == 2 && args[0] == "-object" && args[1] == "help" {
		fmt.Println("List of user creatable objects:\n  rng-random")
		for _, object := range strings.Fields(os.Getenv("TEESTA_TEST_QEMU_OBJECTS")) {
			fmt.Println("  " + object)
		}
		return 0
	}
	if path := os.Getenv("TEESTA_TEST_QEMU_ARGS"); path != "" {
		if err := os.WriteFile(path, []byte(strings.Join(args, "\n")+"\n"), 0644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if path := os.Getenv("TEESTA_TEST_QEMU_REQUEST"); path != "" {
		// Keep the request disk, which the command removes when it ends.
		for _, argument := range args {
			if rest, found := strings.CutPrefix(argument, "file="); found {
				disk, _, _ := strings.Cut(rest, ",")
				data, err := os.ReadFile(disk)
				if err == nil {
					err = os.WriteFile(path, data, 0644)
				}
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					return 1
				}
			}
		}
	}
	fmt.Print("[    0.000000] Linux version stand-in\r\n")
	switch mode {
	case "guest":
		// What the guest tool does in a guest outside a TEE: read the request
		// disk, ask the emulator port for a report, print the evidence.
		var socket, disk string
		for _, argument := range args {
			if path, found := strings.CutPrefix(argument, "socket,id=teesta-emulator,path="); found {
				socket = path
			}
			if rest, found := strings.CutPrefix(argument, "file="); found {
				disk, _, _ = strings.Cut(rest, ",")
			}
		}
		request, err := attest.ReadRequest(disk)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		connection, err := net.Dial("unix", socket)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer connection.Close()
		// The request names the TEE; a guest tool without a name in the
		// request takes its first collector, which is that of SEV-SNP.
		tee := request.TEE
		if tee == "" || os.Getenv("TEESTA_TEST_QEMU_IGNORE_TEE") != "" {
			tee = "sev-snp"
		}
		keyHash, _ := attest.NormalizeKeyHash(request.KeyHash)
		binding := attest.Binding(keyHash, request.Nonce, request.UserData)
		if err := attest.WriteEmulatorMessage(connection, attest.EmulatorRequest{TEE: tee, ReportData: binding[:]}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		var response attest.EmulatorResponse
		if err := attest.ReadEmulatorMessage(connection, &response); err != nil || response.Error != "" {
			fmt.Fprintln(os.Stderr, err, response.Error)
			return 1
		}
		framed, err := attest.EncodeConsole(attest.Evidence{
			Version: attest.EvidenceVersion, TEE: tee, Nonce: request.Nonce, KeyHash: request.KeyHash, UserData: request.UserData, Report: response.Report,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Print(strings.ReplaceAll(string(framed), "\n", "\r\n"))
		fmt.Print("tee-guest: no payload\r\n")
	case "console", "hang":
		if path := os.Getenv("TEESTA_TEST_QEMU_CONSOLE"); path != "" {
			console, err := os.ReadFile(path)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			os.Stdout.Write(console)
		}
		if mode == "hang" {
			time.Sleep(time.Minute)
		}
	case "silent":
		fmt.Print("tee-guest: no payload\r\n")
	case "fail":
		fmt.Fprintln(os.Stderr, "qemu-system-x86_64: failed to initialize kvm: Permission denied")
		return 1
	}
	return 0
}

// guestFixture is a signed sev-snp output directory that `emulate` and
// `launch` accept, with the options that select the stand-in QEMU.
type guestFixture struct {
	commands commandFixture
	dir      string
	tools    string
	qemuArgs string
	digest   string
	base     []string
}

func newGuestFixture(t *testing.T, measurements string) guestFixture {
	t.Helper()
	commands := newCommandFixture(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fixture := guestFixture{
		commands: commands,
		dir:      filepath.Join(commands.root, "out", "sev-snp"),
		tools:    filepath.Join(commands.root, "tools"),
		qemuArgs: filepath.Join(commands.root, "qemu-args"),
		digest:   strings.Repeat("7d", 48),
	}
	if measurements == "" {
		measurements = `{"LAUNCH_DIGEST":{"status":"computed","algorithm":"sha384","value":"` + fixture.digest + `","method":"fixture"}}`
	}
	writeSignedOutputWithFiles(t, fixture.dir, "sev-snp", "sev", measurements, map[string]string{
		"vmlinuz":        "kernel",
		"initrd.cpio.gz": "initrd",
		"cmdline.txt":    "console=ttyS0 rdinit=/init",
		"firmware.fd":    "firmware",
		"launch.json":    `{"cmdline":"cmdline.txt","cpuModel":"EPYC-v4","firmware":"firmware.fd","initrd":"initrd.cpio.gz","kernel":"vmlinuz","kernelHashes":true,"tee":"sev-snp","vcpus":1,"version":1}`,
	})
	fixture.base = []string{fixture.dir, "--qemu", executable, "--tools-dir", fixture.tools}
	t.Setenv("TEESTA_TEST_QEMU", "guest")
	t.Setenv("TEESTA_TEST_QEMU_ARGS", fixture.qemuArgs)
	t.Setenv("TEESTA_TEST_QEMU_OBJECTS", "")
	t.Setenv("TEESTA_TEST_QEMU_CONSOLE", "")
	t.Setenv("TEESTA_TEST_QEMU_REQUEST", "")
	t.Setenv("TEESTA_TEST_QEMU_IGNORE_TEE", "")
	return fixture
}

func (fixture guestFixture) run(command string, extra ...string) (int, string, string) {
	return fixture.commands.run(append(append([]string{command}, fixture.base...), extra...)...)
}

func (fixture guestFixture) qemuStarted() bool {
	_, err := os.Stat(fixture.qemuArgs)
	return err == nil
}

func stubKVM(t *testing.T, usable bool) {
	t.Helper()
	previous := kvmStatus
	kvmStatus = func() (bool, string) {
		if usable {
			return true, "KVM is available"
		}
		return false, "KVM is unavailable: stand-in"
	}
	t.Cleanup(func() { kvmStatus = previous })
}

func TestEmulateBootsAnOutputAndItsEvidenceVerifiesUnderTheEmulationRoot(t *testing.T) {
	fixture := newGuestFixture(t, "")
	stubKVM(t, true)
	nonce := strings.Repeat("a1", 32)
	keyHash := strings.Repeat("b2", 32)
	evidencePath := filepath.Join(fixture.commands.root, "evidence.json")
	root := filepath.Join(fixture.tools, "emulation", "sev-snp", "root.pem")

	code, stdout, stderr := fixture.run("emulate", "--nonce", nonce, "--key-hash", keyHash, "--evidence-out", evidencePath)
	if code != 0 {
		t.Fatalf("emulate returned %d:\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{"Emulating sev-snp for " + fixture.dir + " under QEMU 9.9.0 with KVM", "outside a TEE", "test-only chain " + root, "nothing measures the guest"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not contain %q:\n%s", want, stderr)
		}
	}
	for _, want := range []string{
		"Linux version stand-in", attest.ConsoleBegin, "tee-guest: no payload",
		"Wrote sev-snp evidence to " + evidencePath + "; it is signed by a test-only chain and NOT rooted in hardware",
		"teesta verify " + fixture.dir + " --evidence " + evidencePath + " --nonce " + nonce + " --key-hash " + keyHash + " --emulation-root " + root + " --certificate-identity IDENTITY",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	args, err := os.ReadFile(fixture.qemuArgs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"q35,accel=kvm\n", "virtserialport,chardev=teesta-emulator,name=teesta.emulator\n",
		"-kernel\n" + filepath.Join(fixture.dir, "vmlinuz") + "\n", "-initrd\n" + filepath.Join(fixture.dir, "initrd.cpio.gz") + "\n",
		"-append\nconsole=ttyS0 rdinit=/init\n", ",format=raw,if=none,id=teesta-request,readonly=on\n", "-m\n2048M\n",
	} {
		if !strings.Contains(string(args), want) {
			t.Errorf("QEMU arguments do not contain %q:\n%s", want, args)
		}
	}
	if strings.Contains(string(args), "firmware.fd") || strings.Contains(string(args), "sev-snp-guest") {
		t.Fatalf("emulation used the TEE of the host:\n%s", args)
	}
	evidence, err := attest.ReadEvidence(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(evidence.Nonce) != nonce || hex.EncodeToString(evidence.KeyHash) != keyHash || evidence.TEE != "sev-snp" {
		t.Fatalf("evidence = %#v", evidence)
	}

	identity := []string{"--cosign", fixture.commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
	verify := func(extra ...string) (int, string, string) {
		return fixture.commands.run(append(append([]string{"verify", fixture.dir, "--evidence", evidencePath, "--nonce", nonce}, identity...), extra...)...)
	}
	code, stdout, stderr = verify("--key-hash", keyHash, "--emulation-root", root)
	if code != 0 || !strings.Contains(stdout, "measurement LAUNCH_DIGEST: match (expected "+fixture.digest) || !strings.Contains(stdout, "runtime: pass (NOT rooted in hardware: emulation)") {
		t.Fatalf("verify of the emulated evidence returned %d:\n%s%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "SERIALNUMBER=TEESTA-EMULATION-TEST-ONLY") {
		t.Errorf("the verdict does not show the test-only marker of the chain:\n%s", stdout)
	}
	collateral := filepath.Join(fixture.commands.root, "collateral")
	if err := os.Mkdir(collateral, 0755); err != nil {
		t.Fatal(err)
	}
	if code, stdout, _ := verify("--collateral", collateral); code != 1 || !strings.Contains(stdout, "vendor-chain: fail") {
		t.Fatalf("emulated evidence without the emulation root returned %d:\n%s", code, stdout)
	}
	if code, stdout, _ := fixture.commands.run(append([]string{"verify", fixture.dir, "--evidence", evidencePath, "--nonce", strings.Repeat("00", 32), "--emulation-root", root}, identity...)...); code != 1 || !strings.Contains(stdout, "freshness: fail") {
		t.Fatalf("replayed emulated evidence returned %d:\n%s", code, stdout)
	}

	// The chain persists: a second run signs with the same root, takes a
	// random nonce and writes to the default place.
	before, err := os.ReadFile(root)
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = fixture.run("emulate")
	if code != 0 {
		t.Fatalf("second emulate returned %d:\n%s%s", code, stdout, stderr)
	}
	after, err := os.ReadFile(root)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the emulation root changed between runs: %v", err)
	}
	second, err := attest.ReadEvidence(filepath.Join(fixture.tools, "emulation", "sev-snp-evidence.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Nonce) != 32 || bytes.Equal(second.Nonce, evidence.Nonce) || len(second.KeyHash) != 0 {
		t.Fatalf("second evidence = %#v", second)
	}
	if !strings.Contains(stdout, "--nonce "+hex.EncodeToString(second.Nonce)+" --emulation-root") {
		t.Fatalf("the verify command does not carry the random nonce:\n%s", stdout)
	}
}

func TestEmulateUsesSoftwareEmulationWithoutKVM(t *testing.T) {
	fixture := newGuestFixture(t, "")
	stubKVM(t, false)
	code, stdout, stderr := fixture.run("emulate", "--memory", "512")
	if code != 0 {
		t.Fatalf("emulate returned %d:\n%s%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "TCG software emulation, which is slow (KVM is unavailable: stand-in)") {
		t.Fatalf("stderr does not report software emulation:\n%s", stderr)
	}
	args, err := os.ReadFile(fixture.qemuArgs)
	if err != nil || !strings.Contains(string(args), "q35,accel=tcg\n-cpu\nmax\n") || !strings.Contains(string(args), "-m\n512M\n") {
		t.Fatalf("QEMU arguments: %v\n%s", err, args)
	}
}

func TestEmulateRefusesOutputsItCannotVouchFor(t *testing.T) {
	t.Run("modified firmware", func(t *testing.T) {
		fixture := newGuestFixture(t, "")
		if err := os.WriteFile(filepath.Join(fixture.dir, "firmware.fd"), []byte("other firmware"), 0644); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := fixture.run("emulate")
		if code != 1 || !strings.Contains(stderr, "does not match SHA256SUMS") || !strings.Contains(stderr, "firmware.fd") || fixture.qemuStarted() {
			t.Fatalf("emulate returned %d, QEMU started %t: %s", code, fixture.qemuStarted(), stderr)
		}
	})
	t.Run("modified initrd", func(t *testing.T) {
		fixture := newGuestFixture(t, "")
		if err := os.WriteFile(filepath.Join(fixture.dir, "initrd.cpio.gz"), []byte("other initrd"), 0644); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := fixture.run("emulate"); code != 1 || !strings.Contains(stderr, "does not match SHA256SUMS") || fixture.qemuStarted() {
			t.Fatalf("emulate returned %d: %s", code, stderr)
		}
	})
	t.Run("no launch parameters", func(t *testing.T) {
		fixture := newGuestFixture(t, "")
		other := fixture.commands.outputDir(t, true)
		code, _, stderr := fixture.commands.run("emulate", other, "--qemu", fixture.base[2], "--tools-dir", fixture.tools)
		if code != 1 || !strings.Contains(stderr, "records no launch parameters") || fixture.qemuStarted() {
			t.Fatalf("emulate of an output without launch.json returned %d: %s", code, stderr)
		}
	})
	t.Run("launch digest not computed", func(t *testing.T) {
		fixture := newGuestFixture(t, `{"LAUNCH_DIGEST":{"status":"not-computed","reason":"sev-snp-measure is not in the builder"}}`)
		code, _, stderr := fixture.run("emulate")
		if code != 1 || !strings.Contains(stderr, "records no computed LAUNCH_DIGEST") || fixture.qemuStarted() {
			t.Fatalf("emulate returned %d: %s", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(fixture.tools, "emulation")); err == nil {
			t.Fatal("a chain was created for an output that cannot be emulated")
		}
	})
}

func TestEmulateReportsGuestsWithoutEvidence(t *testing.T) {
	for name, item := range map[string]struct {
		mode  string
		extra []string
		want  string
	}{
		"no evidence on the console": {"silent", nil, "the guest printed no evidence on its console"},
		"QEMU failure":               {"fail", nil, "QEMU failed: qemu-system-x86_64: failed to initialize kvm: Permission denied"},
		"timeout":                    {"hang", []string{"--timeout", "300ms"}, "the guest was stopped before it printed evidence (--timeout 300ms)"},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newGuestFixture(t, "")
			t.Setenv("TEESTA_TEST_QEMU", item.mode)
			code, stdout, stderr := fixture.run("emulate", item.extra...)
			if code != 1 || !strings.Contains(stderr, item.want) || strings.Contains(stdout, "Wrote") {
				t.Fatalf("emulate returned %d:\n%s%s", code, stdout, stderr)
			}
			if _, err := os.Stat(filepath.Join(fixture.tools, "emulation", "sev-snp-evidence.json")); err == nil {
				t.Fatal("an evidence file was written")
			}
		})
	}

	t.Run("evidence that the emulator did not sign", func(t *testing.T) {
		fixture := newGuestFixture(t, "")
		other := sevsnptest.New(t, sevsnptest.Options{})
		framed, err := attest.EncodeConsole(other.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		console := filepath.Join(fixture.commands.root, "console")
		if err := os.WriteFile(console, framed, 0644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TEESTA_TEST_QEMU", "console")
		t.Setenv("TEESTA_TEST_QEMU_CONSOLE", console)
		if code, _, stderr := fixture.run("emulate"); code != 1 || !strings.Contains(stderr, "answers another request than the one attached") {
			t.Fatalf("evidence for another request returned %d: %s", code, stderr)
		}
		if code, _, stderr := fixture.run("emulate", "--nonce", hex.EncodeToString(other.Request.Nonce)); code != 1 || !strings.Contains(stderr, "evidence that this emulator did not sign") {
			t.Fatalf("evidence from another signer returned %d: %s", code, stderr)
		}
	})

	t.Run("evidence before a long-running payload", func(t *testing.T) {
		fixture := newGuestFixture(t, "")
		// The stand-in prints what a first run printed and then keeps running.
		nonce := strings.Repeat("c3", 32)
		if code, stdout, stderr := fixture.run("emulate", "--nonce", nonce); code != 0 {
			t.Fatalf("emulate returned %d:\n%s%s", code, stdout, stderr)
		}
		evidence, err := attest.ReadEvidence(filepath.Join(fixture.tools, "emulation", "sev-snp-evidence.json"))
		if err != nil {
			t.Fatal(err)
		}
		framed, err := attest.EncodeConsole(evidence)
		if err != nil {
			t.Fatal(err)
		}
		console := filepath.Join(fixture.commands.root, "console")
		if err := os.WriteFile(console, framed, 0644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TEESTA_TEST_QEMU", "hang")
		t.Setenv("TEESTA_TEST_QEMU_CONSOLE", console)
		code, _, stderr := fixture.run("emulate", "--nonce", nonce, "--timeout", "500ms")
		// This emulator signed nothing in the second run, so the evidence is
		// refused, but only after the guest was stopped with its evidence.
		if code != 1 || !strings.Contains(stderr, "Stopped the guest; its evidence was printed before that") || !strings.Contains(stderr, "did not sign") {
			t.Fatalf("emulate of a long-running guest returned %d: %s", code, stderr)
		}
	})
}

func TestEmulateAndLaunchUsageErrors(t *testing.T) {
	fixture := newGuestFixture(t, "")
	for _, command := range []string{"emulate", "launch"} {
		for name, args := range map[string][]string{
			"no target":      {command},
			"two targets":    {command, fixture.dir, fixture.dir},
			"bad nonce":      {command, fixture.dir, "--nonce", "xyz"},
			"short key hash": {command, fixture.dir, "--key-hash", "0102"},
			"zero timeout":   {command, fixture.dir, "--timeout", "0s"},
			"missing data":   {command, fixture.dir, "--user-data", filepath.Join(fixture.commands.root, "missing")},
			"unknown option": {command, fixture.dir, "--emulation-root", "x"},
		} {
			if code, _, stderr := fixture.commands.run(args...); code != 2 {
				t.Errorf("%s, %s: returned %d: %s", command, name, code, stderr)
			}
		}
		if code, _, stderr := fixture.commands.run(command, "no-such-target", "--output", filepath.Join(fixture.commands.root, "none"), "--qemu", fixture.base[2]); code != 1 || !strings.Contains(stderr, "holds no build output") {
			t.Errorf("%s of a missing output returned %d: %s", command, code, stderr)
		}
	}
	if code, _, stderr := fixture.run("emulate", "--cbitpos", "51"); code != 2 {
		t.Errorf("emulate accepted a host option: %d: %s", code, stderr)
	}
	if code, _, stderr := fixture.commands.run("emulate", fixture.dir, "--qemu", filepath.Join(fixture.commands.root, "missing-qemu"), "--tools-dir", fixture.tools); code != 1 || !strings.Contains(stderr, "QEMU is unavailable") || !strings.Contains(stderr, "--qemu PATH") {
		t.Errorf("missing QEMU returned %d: %s", code, stderr)
	}
	if fixture.qemuStarted() {
		t.Fatal("QEMU started for a usage error")
	}
}

func stubSEVSNPHost(t *testing.T, value string) {
	t.Helper()
	previous := sevSNPParameter
	sevSNPParameter = filepath.Join(t.TempDir(), "sev_snp")
	if value != "" {
		if err := os.WriteFile(sevSNPParameter, []byte(value+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { sevSNPParameter = previous })
}

func TestLaunchRefusesAHostWithoutSEVSNP(t *testing.T) {
	for name, item := range map[string]struct {
		parameter string
		objects   string
		kvm       bool
		want      []string
	}{
		"no SEV-SNP in KVM, old QEMU, no KVM access": {"", "", false, []string{
			"SEV-SNP host support: this host has no SEV-SNP support in KVM", "use an AMD EPYC host",
			"KVM: KVM is unavailable: stand-in", "QEMU SEV-SNP support:", "has no sev-snp-guest object; use QEMU 9.1 or later",
		}},
		"SEV-SNP disabled": {"N", "sev-snp-guest", true, []string{`SEV-SNP is disabled in KVM`, `is "N"`}},
		"old QEMU":         {"Y", "sev-guest", true, []string{"has no sev-snp-guest object"}},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newGuestFixture(t, "")
			stubSEVSNPHost(t, item.parameter)
			stubKVM(t, item.kvm)
			t.Setenv("TEESTA_TEST_QEMU_OBJECTS", item.objects)
			code, stdout, stderr := fixture.run("launch")
			if code != 1 || fixture.qemuStarted() {
				t.Fatalf("launch returned %d, QEMU started %t:\n%s%s", code, fixture.qemuStarted(), stdout, stderr)
			}
			for _, want := range append(item.want, "required prerequisites are unavailable", "`teesta emulate "+fixture.dir+"` boots it outside a TEE") {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr does not contain %q:\n%s", want, stderr)
				}
			}
		})
	}

	t.Run("this machine", func(t *testing.T) {
		if _, err := os.Stat(sevSNPParameter); err == nil {
			t.Skip("this machine has SEV-SNP support in KVM")
		}
		fixture := newGuestFixture(t, "")
		if code, _, stderr := fixture.run("launch"); code != 1 || !strings.Contains(stderr, "this host has no SEV-SNP support in KVM") || fixture.qemuStarted() {
			t.Fatalf("launch on this machine returned %d: %s", code, stderr)
		}
	})

	t.Run("modified output", func(t *testing.T) {
		fixture := newGuestFixture(t, "")
		stubSEVSNPHost(t, "Y")
		stubKVM(t, true)
		t.Setenv("TEESTA_TEST_QEMU_OBJECTS", "sev-snp-guest")
		for _, name := range []string{"firmware.fd", "launch.json"} {
			original, err := os.ReadFile(filepath.Join(fixture.dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fixture.dir, name), append(original, ' '), 0644); err != nil {
				t.Fatal(err)
			}
			if code, _, stderr := fixture.run("launch"); code != 1 || !strings.Contains(stderr, "does not match SHA256SUMS") || !strings.Contains(stderr, name) || fixture.qemuStarted() {
				t.Fatalf("launch with a modified %s returned %d: %s", name, code, stderr)
			}
			if err := os.WriteFile(filepath.Join(fixture.dir, name), original, 0644); err != nil {
				t.Fatal(err)
			}
		}
		other := fixture.commands.outputDir(t, true)
		if code, _, stderr := fixture.commands.run("launch", other, "--qemu", fixture.base[2], "--tools-dir", fixture.tools); code != 1 || !strings.Contains(stderr, "records no launch parameters") {
			t.Fatalf("launch of a target without launch parameters returned %d: %s", code, stderr)
		}
	})
}

func TestLaunchBootsWithTheRecordedParametersOnAnSEVSNPHost(t *testing.T) {
	fixture := newGuestFixture(t, "")
	stubSEVSNPHost(t, "Y")
	stubKVM(t, true)
	t.Setenv("TEESTA_TEST_QEMU_OBJECTS", "sev-guest sev-snp-guest")
	// The stand-in prints evidence as an SEV-SNP guest would: signed by a key
	// that is not this tool's.
	guest := sevsnptest.New(t, sevsnptest.Options{})
	framed, err := attest.EncodeConsole(guest.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	console := filepath.Join(fixture.commands.root, "console")
	if err := os.WriteFile(console, framed, 0644); err != nil {
		t.Fatal(err)
	}
	userData := filepath.Join(fixture.commands.root, "user-data")
	if err := os.WriteFile(userData, guest.Request.UserData, 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEESTA_TEST_QEMU", "console")
	t.Setenv("TEESTA_TEST_QEMU_CONSOLE", console)
	nonce := hex.EncodeToString(guest.Request.Nonce)
	keyHash := hex.EncodeToString(guest.Request.KeyHash)
	evidencePath := filepath.Join(fixture.commands.root, "evidence.json")

	code, stdout, stderr := fixture.run("launch", "--nonce", nonce, "--key-hash", keyHash, "--user-data", userData, "--evidence-out", evidencePath, "--memory", "4096", "--cbitpos", "47")
	if code != 0 {
		t.Fatalf("launch returned %d:\n%s%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "Launching "+fixture.dir+" as an SEV-SNP guest under QEMU 9.9.0: 1 vCPU of type EPYC-v4, firmware firmware.fd, kernel hashes true") {
		t.Errorf("stderr does not state the launch parameters:\n%s", stderr)
	}
	args, err := os.ReadFile(fixture.qemuArgs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"q35,accel=kvm,confidential-guest-support=sev0,memory-backend=ram1\n", "-cpu\nEPYC-v4\n", "-smp\n1\n", "-m\n4096M\n",
		"memory-backend-memfd,id=ram1,size=4096M,share=true,prealloc=false\n",
		"sev-snp-guest,id=sev0,cbitpos=47,reduced-phys-bits=1,kernel-hashes=on\n",
		"-bios\n" + filepath.Join(fixture.dir, "firmware.fd") + "\n",
		"-kernel\n" + filepath.Join(fixture.dir, "vmlinuz") + "\n", ",id=teesta-request,readonly=on\n",
	} {
		if !strings.Contains(string(args), want) {
			t.Errorf("QEMU arguments do not contain %q:\n%s", want, args)
		}
	}
	if strings.Contains(string(args), "teesta.emulator") || strings.Contains(string(args), "tcg") {
		t.Fatalf("a host launch used emulation:\n%s", args)
	}
	if strings.Contains(stdout, "--emulation-root") || strings.Contains(stdout, "test-only") ||
		!strings.Contains(stdout, "Wrote sev-snp evidence to "+evidencePath+"\n") ||
		!strings.Contains(stdout, "teesta verify "+fixture.dir+" --evidence "+evidencePath+" --nonce "+nonce+" --key-hash "+keyHash+" --certificate-identity IDENTITY") {
		t.Fatalf("stdout of the launch:\n%s", stdout)
	}
	written, err := attest.ReadEvidence(evidencePath)
	if err != nil || !bytes.Equal(written.Report, guest.Evidence.Report) {
		t.Fatalf("the evidence file does not hold the report of the guest: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixture.tools, "emulation", "sev-snp")); err == nil {
		t.Fatal("a launch created an emulation chain")
	}

	// Without --evidence-out the evidence of a launch is kept apart from
	// emulated evidence.
	if code, stdout, stderr := fixture.run("launch", "--nonce", nonce, "--key-hash", keyHash, "--user-data", userData); code != 0 {
		t.Fatalf("launch without --evidence-out returned %d:\n%s%s", code, stdout, stderr)
	}
	if _, err := attest.ReadEvidence(filepath.Join(fixture.tools, "attestation", "sev-snp-evidence.json")); err != nil {
		t.Fatalf("the default evidence file of a launch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixture.tools, "emulation")); err == nil {
		t.Fatal("a launch wrote into the emulation directory")
	}
}

// newTDXGuestFixture is a signed tdx output directory that `launch` accepts.
func newTDXGuestFixture(t *testing.T) guestFixture {
	t.Helper()
	commands := newCommandFixture(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fixture := guestFixture{
		commands: commands,
		dir:      filepath.Join(commands.root, "out", "tdx"),
		tools:    filepath.Join(commands.root, "tools"),
		qemuArgs: filepath.Join(commands.root, "qemu-args"),
	}
	computed := func(value string) string {
		return `{"status":"computed","algorithm":"sha384","value":"` + strings.Repeat(value, 48) + `","method":"fixture"}`
	}
	measurements := `{"MRTD":` + computed("a1") + `,"RTMR0":{"status":"not-computed","reason":"depends on the host"},"RTMR1":` + computed("b2") + `,"RTMR2":` + computed("c3") + `}`
	writeSignedOutputWithFiles(t, fixture.dir, "tdx", "tdx", measurements, map[string]string{
		"vmlinuz":        "kernel",
		"initrd.cpio.gz": "initrd",
		"cmdline.txt":    "console=ttyS0 rdinit=/init",
		"firmware.fd":    "firmware",
		"launch.json":    `{"cmdline":"cmdline.txt","firmware":"firmware.fd","initrd":"initrd.cpio.gz","kernel":"vmlinuz","minMemoryMiB":2817,"tee":"tdx","vcpus":1,"version":1}`,
	})
	fixture.base = []string{fixture.dir, "--qemu", executable, "--tools-dir", fixture.tools}
	t.Setenv("TEESTA_TEST_QEMU", "console")
	t.Setenv("TEESTA_TEST_QEMU_ARGS", fixture.qemuArgs)
	t.Setenv("TEESTA_TEST_QEMU_OBJECTS", "")
	t.Setenv("TEESTA_TEST_QEMU_CONSOLE", "")
	t.Setenv("TEESTA_TEST_QEMU_REQUEST", "")
	return fixture
}

func stubTDXHost(t *testing.T, value string) {
	t.Helper()
	previous := tdxParameter
	tdxParameter = filepath.Join(t.TempDir(), "tdx")
	if value != "" {
		if err := os.WriteFile(tdxParameter, []byte(value+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { tdxParameter = previous })
}

// quoteGenerationSocket listens on a Unix socket, as the quote generation
// service of a TDX host does, and returns its address.
func quoteGenerationSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "qgs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "qgs.socket"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return "unix:" + filepath.Join(dir, "qgs.socket")
}

func TestLaunchRefusesAHostWithoutTDX(t *testing.T) {
	notASocket := filepath.Join(t.TempDir(), "qgs.socket")
	if err := os.WriteFile(notASocket, nil, 0644); err != nil {
		t.Fatal(err)
	}
	for name, item := range map[string]struct {
		parameter string
		objects   string
		kvm       bool
		socket    string
		want      []string
	}{
		"no TDX in KVM, old QEMU, no KVM access, no quote generation service": {"", "sev-snp-guest", false, "unix:/nonexistent/qgs.socket", []string{
			"TDX host support: this host has no TDX support in KVM", "use an Intel Xeon host with TDX enabled",
			"KVM: KVM is unavailable: stand-in", "has no tdx-guest object; use QEMU 10.1 or later",
			"quote generation service: the quote generation service has no socket at /nonexistent/qgs.socket", "or pass its address with --quote-generation",
		}},
		"TDX disabled":                  {"N", "tdx-guest", true, "", []string{"TDX is disabled in KVM", `is "N"`}},
		"old QEMU":                      {"Y", "sev-snp-guest", true, "", []string{"has no tdx-guest object"}},
		"a file in place of the socket": {"Y", "tdx-guest", true, "unix:" + notASocket, []string{notASocket + " is not a socket"}},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newTDXGuestFixture(t)
			stubTDXHost(t, item.parameter)
			// An SEV-SNP host is no TDX host: the requirements are those of the output.
			stubSEVSNPHost(t, "Y")
			stubKVM(t, item.kvm)
			t.Setenv("TEESTA_TEST_QEMU_OBJECTS", item.objects)
			socket := item.socket
			if socket == "" {
				socket = quoteGenerationSocket(t)
			}
			code, stdout, stderr := fixture.run("launch", "--quote-generation", socket)
			if code != 1 || fixture.qemuStarted() {
				t.Fatalf("launch returned %d, QEMU started %t:\n%s%s", code, fixture.qemuStarted(), stdout, stderr)
			}
			for _, want := range append(item.want, "required prerequisites are unavailable", "`teesta emulate "+fixture.dir+"` boots it outside a TEE") {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr does not contain %q:\n%s", want, stderr)
				}
			}
			if strings.Contains(stderr, "SEV-SNP") {
				t.Errorf("a TDX launch reported SEV-SNP requirements:\n%s", stderr)
			}
		})
	}

	t.Run("this machine", func(t *testing.T) {
		if _, err := os.Stat(tdxParameter); err == nil {
			t.Skip("this machine has TDX support in KVM")
		}
		fixture := newTDXGuestFixture(t)
		if code, _, stderr := fixture.run("launch"); code != 1 || !strings.Contains(stderr, "this host has no TDX support in KVM") || fixture.qemuStarted() {
			t.Fatalf("launch on this machine returned %d: %s", code, stderr)
		}
	})

	t.Run("usage", func(t *testing.T) {
		fixture := newTDXGuestFixture(t)
		for _, address := range []string{"tcp:127.0.0.1:4050", "unix:qgs.socket", "vsock:2"} {
			if code, _, stderr := fixture.run("launch", "--quote-generation", address); code != 2 || fixture.qemuStarted() {
				t.Errorf("--quote-generation %q returned %d: %s", address, code, stderr)
			}
		}
		if code, _, stderr := fixture.run("emulate", "--quote-generation", "vsock:2:4050"); code != 2 {
			t.Errorf("emulate accepted a host option: %d: %s", code, stderr)
		}
	})
}

func TestLaunchBootsATDWithTheRecordedParametersOnATDXHost(t *testing.T) {
	fixture := newTDXGuestFixture(t)
	stubTDXHost(t, "Y")
	stubKVM(t, true)
	t.Setenv("TEESTA_TEST_QEMU_OBJECTS", "sev-snp-guest tdx-guest")
	socket := quoteGenerationSocket(t)
	nonce := strings.Repeat("d4", 32)
	nonceBytes, _ := hex.DecodeString(nonce)
	// The stand-in prints what a TD would: evidence of the TEE that the
	// request named. The launch does not appraise it.
	quote := attest.Evidence{Version: attest.EvidenceVersion, TEE: "tdx", Nonce: nonceBytes, Report: []byte("stand-in TD quote")}
	framed, err := attest.EncodeConsole(quote)
	if err != nil {
		t.Fatal(err)
	}
	console := filepath.Join(fixture.commands.root, "console")
	if err := os.WriteFile(console, framed, 0644); err != nil {
		t.Fatal(err)
	}
	requestCopy := filepath.Join(fixture.commands.root, "request.img")
	t.Setenv("TEESTA_TEST_QEMU_CONSOLE", console)
	t.Setenv("TEESTA_TEST_QEMU_REQUEST", requestCopy)

	code, stdout, stderr := fixture.run("launch", "--nonce", nonce, "--quote-generation", socket)
	if code != 0 {
		t.Fatalf("launch returned %d:\n%s%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "Launching "+fixture.dir+" as a TDX guest under QEMU 9.9.0: 1 vCPU, firmware firmware.fd, at least 2817 MiB of memory, quote generation service "+socket) {
		t.Errorf("stderr does not state the launch parameters:\n%s", stderr)
	}
	args, err := os.ReadFile(fixture.qemuArgs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"q35,accel=kvm,kernel-irqchip=split,confidential-guest-support=tdx0\n", "-cpu\nhost\n", "-smp\n1\n", "-m\n2817M\n",
		`{"qom-type":"tdx-guest","id":"tdx0","quote-generation-socket":{"path":"` + strings.TrimPrefix(socket, "unix:") + `","type":"unix"}}` + "\n",
		"-bios\n" + filepath.Join(fixture.dir, "firmware.fd") + "\n",
		"-kernel\n" + filepath.Join(fixture.dir, "vmlinuz") + "\n", "-initrd\n" + filepath.Join(fixture.dir, "initrd.cpio.gz") + "\n",
		"-append\nconsole=ttyS0 rdinit=/init\n", ",id=teesta-request,readonly=on\n",
	} {
		if !strings.Contains(string(args), want) {
			t.Errorf("QEMU arguments do not contain %q:\n%s", want, args)
		}
	}
	for _, unwanted := range []string{"teesta.emulator", "tcg", "sev-snp-guest", "kernel-hashes", "cbitpos"} {
		if strings.Contains(string(args), unwanted) {
			t.Errorf("the QEMU arguments of a TD contain %q:\n%s", unwanted, args)
		}
	}
	// The image carries collectors for several TEEs; the request names TDX.
	request, err := attest.ReadRequest(requestCopy)
	if err != nil {
		t.Fatal(err)
	}
	if request.TEE != "tdx" || !bytes.Equal(request.Nonce, nonceBytes) {
		t.Fatalf("request = %#v", request)
	}
	evidencePath := filepath.Join(fixture.tools, "attestation", "tdx-evidence.json")
	if strings.Contains(stdout, "--emulation-root") || strings.Contains(stdout, "test-only") ||
		!strings.Contains(stdout, "Wrote tdx evidence to "+evidencePath+"\n") ||
		!strings.Contains(stdout, "teesta verify "+fixture.dir+" --evidence "+evidencePath+" --nonce "+nonce+" --certificate-identity IDENTITY") {
		t.Fatalf("stdout of the launch:\n%s", stdout)
	}
	written, err := attest.ReadEvidence(evidencePath)
	if err != nil || !bytes.Equal(written.Report, quote.Report) {
		t.Fatalf("the evidence file does not hold the quote of the guest: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixture.tools, "emulation")); err == nil {
		t.Fatal("a launch created an emulation chain")
	}

	// More memory than the measurements need is fine; less is refused, since
	// the hardware would then report other values than the build recorded.
	if err := os.Remove(fixture.qemuArgs); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := fixture.run("launch", "--nonce", nonce, "--quote-generation", socket, "--memory", "2048"); code != 2 || !strings.Contains(stderr, "below the 2817 MiB that the measurements of this output were computed for") || fixture.qemuStarted() {
		t.Fatalf("launch with too little memory returned %d: %s", code, stderr)
	}
	if code, stdout, stderr := fixture.run("launch", "--nonce", nonce, "--quote-generation", "vsock:2:4050", "--memory", "8192"); code != 0 {
		t.Fatalf("launch with a vsock quote generation service returned %d:\n%s%s", code, stdout, stderr)
	}
	args, err = os.ReadFile(fixture.qemuArgs)
	if err != nil || !strings.Contains(string(args), `"quote-generation-socket":{"cid":"2","port":"4050","type":"vsock"}`) || !strings.Contains(string(args), "-m\n8192M\n") {
		t.Fatalf("QEMU arguments with a vsock address: %v\n%s", err, args)
	}

	// Without --quote-generation the launch takes the Unix socket of the
	// service when it exists, and its vsock port otherwise.
	previous := quoteGenerationUnixSocket
	t.Cleanup(func() { quoteGenerationUnixSocket = previous })
	quoteGenerationUnixSocket = filepath.Join(fixture.commands.root, "no-qgs.socket")
	if code, _, stderr := fixture.run("launch", "--nonce", nonce); code != 0 || !strings.Contains(stderr, "quote generation service vsock:2:4050") {
		t.Fatalf("launch without a Unix socket of the service returned %d: %s", code, stderr)
	}
	quoteGenerationUnixSocket = strings.TrimPrefix(socket, "unix:")
	if code, _, stderr := fixture.run("launch", "--nonce", nonce); code != 0 || !strings.Contains(stderr, "quote generation service "+socket) {
		t.Fatalf("launch with the Unix socket of the service returned %d: %s", code, stderr)
	}

	// Evidence for another request than the one attached is not taken.
	if code, _, stderr := fixture.run("launch", "--nonce", strings.Repeat("00", 32), "--quote-generation", socket); code != 1 || !strings.Contains(stderr, "answers another request than the one attached") {
		t.Fatalf("evidence for another request returned %d: %s", code, stderr)
	}
}

func TestEmulateSignsTDXQuotesForATDXOutput(t *testing.T) {
	fixture := newTDXGuestFixture(t)
	stubKVM(t, true)
	t.Setenv("TEESTA_TEST_QEMU", "guest")
	requestCopy := filepath.Join(fixture.commands.root, "request.img")
	t.Setenv("TEESTA_TEST_QEMU_REQUEST", requestCopy)
	nonce := strings.Repeat("e5", 32)
	root := filepath.Join(fixture.tools, "emulation", "tdx", "root.pem")
	evidencePath := filepath.Join(fixture.tools, "emulation", "tdx-evidence.json")

	code, stdout, stderr := fixture.run("emulate", "--nonce", nonce)
	if code != 0 {
		t.Fatalf("emulate returned %d:\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{"Emulating tdx for " + fixture.dir, "test-only chain " + root, "state the recorded MRTD, RTMR1, RTMR2, and zeros for the other registers; nothing measures the guest"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not contain %q:\n%s", want, stderr)
		}
	}
	if !strings.Contains(stdout, "Wrote tdx evidence to "+evidencePath+"; it is signed by a test-only chain and NOT rooted in hardware") ||
		!strings.Contains(stdout, "--nonce "+nonce+" --emulation-root "+root+" --certificate-identity IDENTITY") {
		t.Fatalf("stdout of the emulation:\n%s", stdout)
	}
	args, err := os.ReadFile(fixture.qemuArgs)
	if err != nil {
		t.Fatal(err)
	}
	// The guest gets the memory that the measurements were computed for, and
	// no TEE of the host.
	if !strings.Contains(string(args), "-m\n2817M\n") || strings.Contains(string(args), "tdx-guest") || strings.Contains(string(args), "firmware.fd") {
		t.Fatalf("QEMU arguments:\n%s", args)
	}
	request, err := attest.ReadRequest(requestCopy)
	if err != nil || request.TEE != "tdx" {
		t.Fatalf("the request does not name the TEE of the emulator: %#v, %v", request, err)
	}
	if info, err := os.Stat(filepath.Join(fixture.tools, "emulation", "tdx", "pck.key")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("key of the TDX emulation chain: %v, %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(fixture.tools, "emulation", "sev-snp")); err == nil {
		t.Fatal("the emulation of a TDX output created an SEV-SNP chain")
	}

	identity := []string{"--cosign", fixture.commands.cosign, "--certificate-identity", "ci@example.com", "--certificate-oidc-issuer", "https://issuer.example"}
	verify := func(extra ...string) (int, string, string) {
		return fixture.commands.run(append(append([]string{"verify", fixture.dir, "--evidence", evidencePath}, identity...), extra...)...)
	}
	code, stdout, stderr = verify("--nonce", nonce, "--emulation-root", root)
	if code != 0 {
		t.Fatalf("verify of the emulated quote returned %d:\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"vendor-chain: pass", "report-signature: pass", "tcb-status: not-checked", "freshness: pass", "appraisal-policy: pass",
		"measurement MRTD: match (expected " + strings.Repeat("a1", 48), "measurement RTMR1: match", "measurement RTMR2: match",
		"measurement RTMR0: not-compared", "measurements: pass (3 of 4 measurements compared, all match)",
		"SERIALNUMBER=TEESTA-EMULATION-TEST-ONLY", "runtime: pass (NOT rooted in hardware: emulation)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("verify output does not contain %q:\n%s", want, stdout)
		}
	}
	collateral := filepath.Join(fixture.commands.root, "collateral")
	if err := os.Mkdir(collateral, 0755); err != nil {
		t.Fatal(err)
	}
	for name, item := range map[string]struct {
		args []string
		want string
	}{
		"without the emulation root": {[]string{"--nonce", nonce, "--collateral", collateral}, "vendor-chain: fail"},
		"another nonce":              {[]string{"--nonce", strings.Repeat("00", 32), "--emulation-root", root}, "freshness: fail"},
		// The emulator states zeros for the register that the build did not compute.
		"a reference for RTMR0": {[]string{"--nonce", nonce, "--emulation-root", root, "--reference", "RTMR0=" + strings.Repeat("a1", 48)}, "measurement RTMR0: mismatch"},
	} {
		if code, stdout, _ := verify(item.args...); code != 1 || !strings.Contains(stdout, item.want) || !strings.Contains(stdout, "runtime: fail") {
			t.Errorf("%s returned %d:\n%s", name, code, stdout)
		}
	}
	if code, stdout, _ := verify("--nonce", nonce, "--emulation-root", root, "--reference", "RTMR0="+strings.Repeat("00", 48)); code != 0 || !strings.Contains(stdout, "measurement RTMR0: match") {
		t.Fatalf("a reference of zeros for RTMR0 returned %d:\n%s", code, stdout)
	}

	// A guest that asks for evidence of another TEE is refused by the
	// emulator, and prints no evidence.
	t.Setenv("TEESTA_TEST_QEMU_IGNORE_TEE", "1")
	if code, _, stderr := fixture.run("emulate", "--nonce", nonce); code != 1 || !strings.Contains(stderr, `this emulator signs tdx evidence, not "sev-snp"`) {
		t.Fatalf("a guest that asked for another TEE returned %d: %s", code, stderr)
	}
	t.Setenv("TEESTA_TEST_QEMU_IGNORE_TEE", "")

	// An output without a computed register has nothing to state.
	other := newTDXGuestFixture(t)
	t.Setenv("TEESTA_TEST_QEMU", "guest")
	measurements := filepath.Join(other.dir, "measurements.json")
	data, err := os.ReadFile(measurements)
	if err != nil {
		t.Fatal(err)
	}
	notComputed := strings.ReplaceAll(string(data), `"status":"computed"`, `"status":"not-computed"`)
	if notComputed == string(data) {
		t.Fatal("the fixture has no computed measurement")
	}
	writeSignedOutputWithFiles(t, other.dir, "tdx", "tdx", `{"MRTD":{"status":"not-computed","reason":"fixture"},"RTMR1":{"status":"not-computed","reason":"fixture"},"RTMR2":{"status":"not-computed","reason":"fixture"}}`, map[string]string{
		"vmlinuz": "kernel", "initrd.cpio.gz": "initrd", "cmdline.txt": "console=ttyS0 rdinit=/init", "firmware.fd": "firmware",
		"launch.json": `{"cmdline":"cmdline.txt","firmware":"firmware.fd","initrd":"initrd.cpio.gz","kernel":"vmlinuz","minMemoryMiB":2817,"tee":"tdx","vcpus":1,"version":1}`,
	})
	if code, _, stderr := other.run("emulate"); code != 1 || !strings.Contains(stderr, "records no computed MRTD, RTMR1 or RTMR2") || other.qemuStarted() {
		t.Fatalf("emulate of an output without computed registers returned %d: %s", code, stderr)
	}
}

func TestUsageListsEmulateAndLaunch(t *testing.T) {
	var usage bytes.Buffer
	printUsage(&usage)
	for _, want := range []string{"emulate <target|dir>", "launch <target|dir>", "Guest options (emulate, launch): --output DIR --tools-dir DIR --nonce HEX", "Host options (launch): --cbitpos N --reduced-phys-bits N --quote-generation unix:PATH|vsock:CID:PORT"} {
		if !strings.Contains(usage.String(), want) {
			t.Errorf("usage does not contain %q:\n%s", want, usage.String())
		}
	}
}
