package launch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

const validConfig = `{"cmdline":"cmdline.txt","cpuModel":"EPYC-v4","firmware":"firmware.fd","initrd":"initrd.cpio.gz","kernel":"vmlinuz","kernelHashes":true,"tee":"sev-snp","vcpus":1,"version":1}`

// writeOutput creates an output directory with the given launch.json and a
// SHA256SUMS that lists every file except those named in unlisted.
func writeOutput(t *testing.T, config string, unlisted ...string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"vmlinuz":        "kernel",
		"initrd.cpio.gz": "initrd",
		"cmdline.txt":    "console=ttyS0 rdinit=/init",
		"firmware.fd":    "firmware",
		"launch.json":    config,
	}
	var sums strings.Builder
	for _, name := range []string{"vmlinuz", "initrd.cpio.gz", "cmdline.txt", "firmware.fd", "launch.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(files[name]), 0644); err != nil {
			t.Fatal(err)
		}
		skip := false
		for _, other := range unlisted {
			skip = skip || other == name
		}
		if skip {
			continue
		}
		digest := sha256.Sum256([]byte(files[name]))
		sums.WriteString(hex.EncodeToString(digest[:]) + "  " + name + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadReadsTheLaunchParametersOfAVerifiedOutput(t *testing.T) {
	dir := writeOutput(t, validConfig)
	output, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Version: 1, TEE: "sev-snp", Firmware: "firmware.fd", Kernel: "vmlinuz", Initrd: "initrd.cpio.gz", Cmdline: "cmdline.txt", VCPUs: 1, CPUModel: "EPYC-v4", KernelHashes: true}
	if output.Config != want || output.Cmdline != "console=ttyS0 rdinit=/init" || output.Dir != dir {
		t.Fatalf("output = %#v", output)
	}
}

func TestLoadRefusesOutputsThatDoNotMatchTheirChecksums(t *testing.T) {
	for _, name := range []string{"firmware.fd", "launch.json", "vmlinuz", "initrd.cpio.gz", "cmdline.txt"} {
		t.Run(name, func(t *testing.T) {
			dir := writeOutput(t, validConfig)
			if err := os.WriteFile(filepath.Join(dir, name), []byte("modified"), 0644); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "does not match SHA256SUMS") || !strings.Contains(err.Error(), name) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		dir := writeOutput(t, validConfig)
		if err := os.Remove(filepath.Join(dir, "firmware.fd")); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "does not match SHA256SUMS") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("no checksums", func(t *testing.T) {
		if _, err := Load(t.TempDir()); err == nil || !strings.Contains(err.Error(), "holds no build output") {
			t.Fatalf("error for an empty directory = %v", err)
		}
	})
}

func TestLoadRefusesInvalidLaunchParameters(t *testing.T) {
	replace := func(old, new string) string { return strings.Replace(validConfig, old, new, 1) }
	for name, item := range map[string]struct {
		config   string
		unlisted []string
		want     string
	}{
		"launch.json not listed": {validConfig, []string{"launch.json"}, "no launch.json in SHA256SUMS"},
		"firmware not listed":    {validConfig, []string{"firmware.fd"}, "firmware file firmware.fd of launch.json is not listed"},
		"kernel not listed":      {validConfig, []string{"vmlinuz"}, "kernel file vmlinuz of launch.json is not listed"},
		"not JSON":               {"launch", nil, "decode launch.json"},
		"unknown field":          {replace(`"version":1`, `"version":1,"debug":true`), nil, "decode launch.json"},
		"other version":          {replace(`"version":1`, `"version":2`), nil, "unsupported version 2"},
		"other TEE":              {replace(`"tee":"sev-snp"`, `"tee":"nitro"`), nil, `TEE "nitro"`},
		"no vCPU":                {replace(`"vcpus":1`, `"vcpus":0`), nil, "invalid vCPU count 0"},
		"CPU model with options": {replace(`"cpuModel":"EPYC-v4"`, `"cpuModel":"EPYC-v4,+x2apic"`), nil, "invalid CPU model"},
		"no CPU model":           {replace(`"cpuModel":"EPYC-v4"`, `"cpuModel":""`), nil, "invalid CPU model"},
		"firmware outside":       {replace(`"firmware":"firmware.fd"`, `"firmware":"../firmware.fd"`), nil, "invalid firmware file"},
		"absolute kernel":        {replace(`"kernel":"vmlinuz"`, `"kernel":"/boot/vmlinuz"`), nil, "invalid kernel file"},
		"no initrd":              {replace(`"initrd":"initrd.cpio.gz"`, `"initrd":""`), nil, "invalid initrd file"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeOutput(t, item.config, item.unlisted...)); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}
}

func TestQEMUArgsForEmulation(t *testing.T) {
	output, err := Load(writeOutput(t, validConfig))
	if err != nil {
		t.Fatal(err)
	}
	args, err := output.QEMUArgs(Options{Mode: ModeEmulate, KVM: true, RequestDisk: "/tmp/request.img", EmulatorSocket: "/tmp/emulator.sock"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-nodefaults", "-no-reboot", "-display", "none", "-serial", "stdio",
		"-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "1", "-m", "2048M",
		"-device", "virtio-serial-pci",
		"-chardev", "socket,id=teesta-emulator,path=/tmp/emulator.sock",
		"-device", "virtserialport,chardev=teesta-emulator,name=teesta.emulator",
		"-kernel", filepath.Join(output.Dir, "vmlinuz"),
		"-initrd", filepath.Join(output.Dir, "initrd.cpio.gz"),
		"-append", "console=ttyS0 rdinit=/init",
		"-drive", "file=/tmp/request.img,format=raw,if=none,id=teesta-request,readonly=on",
		"-device", "virtio-blk-pci,drive=teesta-request",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %q\nwant   %q", args, want)
	}
	// Emulation boots no firmware of the output and names no TEE object.
	joined := strings.Join(args, " ")
	for _, unwanted := range []string{"firmware.fd", "sev-snp-guest", "confidential-guest-support"} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("emulation arguments contain %q", unwanted)
		}
	}

	software, err := output.QEMUArgs(Options{Mode: ModeEmulate, MemoryMiB: 512, EmulatorSocket: "/tmp/emulator.sock"})
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(software, " ")
	if !strings.Contains(joined, "-machine q35,accel=tcg -cpu max") || !strings.Contains(joined, "-m 512M") || strings.Contains(joined, "-drive") {
		t.Fatalf("software emulation arguments = %q", software)
	}
}

func TestQEMUArgsForTheSEVSNPHost(t *testing.T) {
	output, err := Load(writeOutput(t, validConfig))
	if err != nil {
		t.Fatal(err)
	}
	args, err := output.QEMUArgs(Options{Mode: ModeHost, KVM: true, MemoryMiB: 1024, RequestDisk: "/tmp/request.img", CBitPos: 51, ReducedPhysBits: 1})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-nodefaults", "-no-reboot", "-display", "none", "-serial", "stdio",
		"-machine", "q35,accel=kvm,confidential-guest-support=sev0,memory-backend=ram1",
		"-cpu", "EPYC-v4", "-smp", "1", "-m", "1024M",
		"-object", "memory-backend-memfd,id=ram1,size=1024M,share=true,prealloc=false",
		"-object", "sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,kernel-hashes=on",
		"-bios", filepath.Join(output.Dir, "firmware.fd"),
		"-kernel", filepath.Join(output.Dir, "vmlinuz"),
		"-initrd", filepath.Join(output.Dir, "initrd.cpio.gz"),
		"-append", "console=ttyS0 rdinit=/init",
		"-drive", "file=/tmp/request.img,format=raw,if=none,id=teesta-request,readonly=on",
		"-device", "virtio-blk-pci,drive=teesta-request",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %q\nwant   %q", args, want)
	}
	if strings.Contains(strings.Join(args, " "), "teesta.emulator") {
		t.Fatal("a host launch has an emulator port")
	}
}

func TestQEMUArgsRejectInvalidOptions(t *testing.T) {
	output, err := Load(writeOutput(t, validConfig))
	if err != nil {
		t.Fatal(err)
	}
	for name, item := range map[string]struct {
		options Options
		want    string
	}{
		"emulation without a socket":   {Options{Mode: ModeEmulate}, "needs the socket of the emulator"},
		"host launch without KVM":      {Options{Mode: ModeHost, CBitPos: 51, ReducedPhysBits: 1}, "needs KVM"},
		"host launch without cbitpos":  {Options{Mode: ModeHost, KVM: true, ReducedPhysBits: 1}, "invalid memory encryption parameters"},
		"too little memory":            {Options{Mode: ModeEmulate, EmulatorSocket: "/s", MemoryMiB: 64}, "below 256 MiB"},
		"comma in the request disk":    {Options{Mode: ModeEmulate, EmulatorSocket: "/s", RequestDisk: "/tmp/a,b.img"}, "contains a comma"},
		"comma in the emulator socket": {Options{Mode: ModeEmulate, EmulatorSocket: "/tmp/a,b.sock"}, "contains a comma"},
		"unknown mode":                 {Options{Mode: Mode(9)}, "unknown launch mode"},
	} {
		if _, err := output.QEMUArgs(item.options); err == nil || !strings.Contains(err.Error(), item.want) {
			t.Errorf("%s: error = %v, want %q", name, err, item.want)
		}
	}
}

const tdxConfig = `{"cmdline":"cmdline.txt","firmware":"firmware.fd","initrd":"initrd.cpio.gz","kernel":"vmlinuz","minMemoryMiB":2817,"tee":"tdx","vcpus":1,"version":1}`

func TestQEMUArgsForTheTDXHost(t *testing.T) {
	output, err := Load(writeOutput(t, tdxConfig))
	if err != nil {
		t.Fatal(err)
	}
	if output.Config.TEE != TEETDX || output.Config.MinMemoryMiB != 2817 {
		t.Fatalf("config = %#v", output.Config)
	}
	args, err := output.QEMUArgs(Options{Mode: ModeHost, KVM: true, RequestDisk: "/tmp/request.img", QuoteGeneration: "unix:" + QuoteGenerationUnixSocket})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-nodefaults", "-no-reboot", "-display", "none", "-serial", "stdio",
		"-machine", "q35,accel=kvm,kernel-irqchip=split,confidential-guest-support=tdx0",
		"-cpu", "host", "-smp", "1", "-m", "2817M",
		"-object", `{"qom-type":"tdx-guest","id":"tdx0","quote-generation-socket":{"path":"/var/run/tdx-qgs/qgs.socket","type":"unix"}}`,
		"-bios", filepath.Join(output.Dir, "firmware.fd"),
		"-kernel", filepath.Join(output.Dir, "vmlinuz"),
		"-initrd", filepath.Join(output.Dir, "initrd.cpio.gz"),
		"-append", "console=ttyS0 rdinit=/init",
		"-drive", "file=/tmp/request.img,format=raw,if=none,id=teesta-request,readonly=on",
		"-device", "virtio-blk-pci,drive=teesta-request",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %q\nwant   %q", args, want)
	}
	joined := strings.Join(args, " ")
	for _, unwanted := range []string{"teesta.emulator", "sev-snp-guest", "tcg"} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("TDX host arguments contain %q", unwanted)
		}
	}

	vsock, err := output.QEMUArgs(Options{Mode: ModeHost, KVM: true, MemoryMiB: 4096, QuoteGeneration: "vsock:2:4050"})
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(vsock, " ")
	if !strings.Contains(joined, `"quote-generation-socket":{"cid":"2","port":"4050","type":"vsock"}`) || !strings.Contains(joined, "-m 4096M") {
		t.Fatalf("vsock arguments = %q", vsock)
	}

	// The emulator boots the same files as an ordinary machine, with the
	// memory that the measurements were computed for.
	emulated, err := output.QEMUArgs(Options{Mode: ModeEmulate, EmulatorSocket: "/tmp/emulator.sock"})
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(emulated, " ")
	if !strings.Contains(joined, "-m 2817M") || strings.Contains(joined, "tdx-guest") || strings.Contains(joined, "firmware.fd") {
		t.Fatalf("emulation arguments of a TDX output = %q", emulated)
	}

	for name, item := range map[string]struct {
		options Options
		want    string
	}{
		"memory below the measured minimum": {Options{Mode: ModeHost, KVM: true, MemoryMiB: 2048, QuoteGeneration: "unix:" + QuoteGenerationUnixSocket}, "below the 2817 MiB that the measurements of this output were computed for"},
		"emulation below the minimum":       {Options{Mode: ModeEmulate, EmulatorSocket: "/s", MemoryMiB: 1024}, "below the 2817 MiB"},
		"no quote generation service":       {Options{Mode: ModeHost, KVM: true}, "neither unix:PATH nor vsock:CID:PORT"},
		"relative socket":                   {Options{Mode: ModeHost, KVM: true, QuoteGeneration: "unix:qgs.socket"}, "needs an absolute path"},
		"vsock without a port":              {Options{Mode: ModeHost, KVM: true, QuoteGeneration: "vsock:2"}, "is not vsock:CID:PORT"},
		"vsock with a name":                 {Options{Mode: ModeHost, KVM: true, QuoteGeneration: "vsock:host:4050"}, "is not vsock:CID:PORT"},
		"TCP":                               {Options{Mode: ModeHost, KVM: true, QuoteGeneration: "tcp:127.0.0.1:4050"}, "neither unix:PATH nor vsock:CID:PORT"},
		"no KVM":                            {Options{Mode: ModeHost, QuoteGeneration: "unix:" + QuoteGenerationUnixSocket}, "needs KVM"},
	} {
		if _, err := output.QEMUArgs(item.options); err == nil || !strings.Contains(err.Error(), item.want) {
			t.Errorf("%s: error = %v, want %q", name, err, item.want)
		}
	}
}

func TestLoadRefusesInvalidTDXLaunchParameters(t *testing.T) {
	replace := func(old, new string) string { return strings.Replace(tdxConfig, old, new, 1) }
	for name, item := range map[string]struct {
		config string
		want   string
	}{
		"CPU model":             {replace(`"vcpus":1`, `"vcpus":1,"cpuModel":"EPYC-v4"`), "names parameters of an SEV-SNP launch for a TDX guest"},
		"kernel hashes":         {replace(`"vcpus":1`, `"vcpus":1,"kernelHashes":true`), "names parameters of an SEV-SNP launch for a TDX guest"},
		"negative memory":       {replace(`"minMemoryMiB":2817`, `"minMemoryMiB":-1`), "invalid minimum memory size"},
		"memory for SEV-SNP":    {strings.Replace(validConfig, `"vcpus":1`, `"vcpus":1,"minMemoryMiB":2817`, 1), "no parameter of an SEV-SNP launch"},
		"another TEE":           {replace(`"tee":"tdx"`, `"tee":"cca"`), `TEE "cca"`},
		"memory of a disk boot": {`{"boot":"disk","disk":"vmlinuz","firmware":"firmware.fd","minMemoryMiB":2817,"vcpus":1,"version":1}`, "boots a disk and names parameters of a direct kernel boot"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeOutput(t, item.config)); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}
}

func fakeQEMU(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the QEMU stand-in is a POSIX shell script")
	}
	path := filepath.Join(t.TempDir(), "qemu")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunCapturesTheConsoleAndReportsFailures(t *testing.T) {
	var live bytes.Buffer
	console, err := Run(context.Background(), fakeQEMU(t, `printf 'booting %s\n' "$2"; printf 'done\n'`), []string{"-kernel", "vmlinuz"}, &live)
	if err != nil {
		t.Fatal(err)
	}
	if string(console) != "booting vmlinuz\ndone\n" || live.String() != string(console) {
		t.Fatalf("console = %q, live = %q", console, live.String())
	}

	console, err = Run(context.Background(), fakeQEMU(t, `echo partial; echo 'qemu: no such machine' >&2; exit 1`), nil, &live)
	if err == nil || !strings.Contains(err.Error(), "QEMU failed: qemu: no such machine") || string(console) != "partial\n" {
		t.Fatalf("console = %q, error = %v", console, err)
	}

	if _, err := Run(context.Background(), filepath.Join(t.TempDir(), "missing"), nil, &live); err == nil {
		t.Fatal("a missing QEMU binary ran")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	console, err = Run(ctx, fakeQEMU(t, `echo started; exec sleep 30`), nil, &live)
	if !errors.Is(err, context.DeadlineExceeded) || string(console) != "started\n" {
		t.Fatalf("console = %q, error = %v", console, err)
	}
}

const diskConfig = `{"boot":"disk","disk":"disk.raw","firmware":"firmware.fd","vcpus":1,"version":1}`

// writeDiskOutput creates an output directory that boots from a disk image.
func writeDiskOutput(t *testing.T, config string) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for name, content := range map[string]string{"disk.raw": "disk", "firmware.fd": "firmware", "launch.json": config} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(content))
		sums.WriteString(hex.EncodeToString(digest[:]) + "  " + name + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestDiskBootIsEmulatedWithItsFirmwareAndNeverLaunchedInATEE(t *testing.T) {
	output, err := Load(writeDiskOutput(t, diskConfig))
	if err != nil {
		t.Fatal(err)
	}
	if !output.Config.BootsDisk() || output.Config.TEE != "" || output.Cmdline != "" {
		t.Fatalf("output = %#v", output)
	}
	args, err := output.QEMUArgs(Options{Mode: ModeEmulate, KVM: true, RequestDisk: "/tmp/request.img", EmulatorSocket: "/tmp/emulator.sock"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-nodefaults", "-no-reboot", "-display", "none", "-serial", "stdio",
		"-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "1", "-m", "2048M",
		"-device", "virtio-serial-pci",
		"-chardev", "socket,id=teesta-emulator,path=/tmp/emulator.sock",
		"-device", "virtserialport,chardev=teesta-emulator,name=teesta.emulator",
		"-bios", filepath.Join(output.Dir, "firmware.fd"),
		"-drive", "file=" + filepath.Join(output.Dir, "disk.raw") + ",format=raw,if=none,id=teesta-boot,readonly=on",
		"-device", "virtio-blk-pci,drive=teesta-boot,bootindex=0",
		"-drive", "file=/tmp/request.img,format=raw,if=none,id=teesta-request,readonly=on",
		"-device", "virtio-blk-pci,drive=teesta-request",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %q\nwant   %q", args, want)
	}
	if _, err := output.QEMUArgs(Options{Mode: ModeHost, KVM: true, CBitPos: 51, ReducedPhysBits: 1}); err == nil || !strings.Contains(err.Error(), "no launch parameters for the TEE of a host") {
		t.Fatalf("host launch of a disk image: %v", err)
	}
}

func TestLoadRefusesInvalidDiskBootParameters(t *testing.T) {
	replace := func(old, new string) string { return strings.Replace(diskConfig, old, new, 1) }
	for name, item := range map[string]struct{ config, want string }{
		"no disk":            {replace(`"disk":"disk.raw",`, ""), "invalid disk file"},
		"disk outside":       {replace(`"disk":"disk.raw"`, `"disk":"../disk.raw"`), "invalid disk file"},
		"disk not listed":    {replace(`"disk":"disk.raw"`, `"disk":"other.raw"`), "disk file other.raw of launch.json is not listed"},
		"names a TEE":        {replace(`"boot":"disk"`, `"boot":"disk","tee":"sev-snp"`), "names parameters of a direct kernel boot"},
		"names a kernel":     {replace(`"boot":"disk"`, `"boot":"disk","kernel":"vmlinuz"`), "names parameters of a direct kernel boot"},
		"unknown boot":       {replace(`"boot":"disk"`, `"boot":"network"`), `unknown boot method "network"`},
		"no vCPU":            {replace(`"vcpus":1`, `"vcpus":0`), "invalid vCPU count"},
		"direct with a disk": {strings.Replace(validConfig, `"vcpus":1`, `"vcpus":1,"disk":"disk.raw"`, 1), "names a disk for a direct kernel boot"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeDiskOutput(t, item.config)
			if name == "direct with a disk" {
				dir = writeOutput(t, item.config)
			}
			if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}
}
