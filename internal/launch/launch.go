// Package launch boots the output of a build under QEMU: it checks the files
// against SHA256SUMS, reads the launch parameters that the build recorded and
// builds the QEMU command line from them.
package launch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/shore-technologies/teesta/internal/signing"
)

// ConfigFilename is the artifact that holds the launch parameters.
const ConfigFilename = "launch.json"

// TEESEVSNP and TEETDX are the values of Config.TEE for an AMD SEV-SNP guest
// and for an Intel TDX guest.
const (
	TEESEVSNP = "sev-snp"
	TEETDX    = "tdx"
)

// BootDisk is the value of Config.Boot for an output that boots from its
// disk image through UEFI firmware. Such an output names no TEE: it is made
// for services that boot the disk with their own firmware.
const BootDisk = "disk"

// Config is launch.json: the files to boot and the parameters that define
// the launch measurement.
type Config struct {
	Version      int    `json:"version"`
	TEE          string `json:"tee,omitempty"`
	Boot         string `json:"boot,omitempty"`
	Disk         string `json:"disk,omitempty"`
	Firmware     string `json:"firmware"`
	Kernel       string `json:"kernel,omitempty"`
	Initrd       string `json:"initrd,omitempty"`
	Cmdline      string `json:"cmdline,omitempty"`
	VCPUs        int    `json:"vcpus"`
	CPUModel     string `json:"cpuModel,omitempty"`
	KernelHashes bool   `json:"kernelHashes,omitempty"`
	// MinMemoryMiB is the least guest memory for which the measurements of
	// the output hold.
	MinMemoryMiB int `json:"minMemoryMiB,omitempty"`
}

// BootsDisk reports whether the output boots from its disk image.
func (config Config) BootsDisk() bool {
	return config.Boot == BootDisk
}

// Output is a build output whose files match SHA256SUMS.
type Output struct {
	Dir     string
	Config  Config
	Cmdline string
}

// Load verifies every file of the output directory against SHA256SUMS and
// reads launch.json. Every file that launch.json names must be listed in
// SHA256SUMS.
func Load(dir string) (Output, error) {
	if _, err := os.Stat(filepath.Join(dir, "SHA256SUMS")); errors.Is(err, os.ErrNotExist) {
		return Output{}, fmt.Errorf("%s holds no build output: it has no SHA256SUMS", dir)
	}
	if err := signing.VerifyChecksums(dir); err != nil {
		return Output{}, fmt.Errorf("the output does not match SHA256SUMS: %w", err)
	}
	listed, err := listedFiles(dir)
	if err != nil {
		return Output{}, err
	}
	if !listed[ConfigFilename] {
		return Output{}, fmt.Errorf("the output has no %s in SHA256SUMS; its target records no launch parameters", ConfigFilename)
	}
	data, err := os.ReadFile(filepath.Join(dir, ConfigFilename))
	if err != nil {
		return Output{}, fmt.Errorf("read %s: %w", ConfigFilename, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Output{}, fmt.Errorf("decode %s: %w", ConfigFilename, err)
	}
	if config.Version != 1 {
		return Output{}, fmt.Errorf("%s has unsupported version %d", ConfigFilename, config.Version)
	}
	if config.VCPUs < 1 || config.VCPUs > 512 {
		return Output{}, fmt.Errorf("%s has an invalid vCPU count %d", ConfigFilename, config.VCPUs)
	}
	files := map[string]string{"firmware": config.Firmware}
	switch config.Boot {
	case BootDisk:
		if config.TEE != "" || config.Kernel != "" || config.Initrd != "" || config.Cmdline != "" || config.CPUModel != "" || config.KernelHashes || config.MinMemoryMiB != 0 {
			return Output{}, fmt.Errorf("%s boots a disk and names parameters of a direct kernel boot", ConfigFilename)
		}
		files["disk"] = config.Disk
	case "":
		if config.Disk != "" {
			return Output{}, fmt.Errorf("%s names a disk for a direct kernel boot", ConfigFilename)
		}
		switch config.TEE {
		case TEESEVSNP:
			if config.CPUModel == "" || strings.ContainsAny(config.CPUModel, ", \t\n") {
				return Output{}, fmt.Errorf("%s has an invalid CPU model %q", ConfigFilename, config.CPUModel)
			}
			if config.MinMemoryMiB != 0 {
				return Output{}, fmt.Errorf("%s names a minimum memory size, which is no parameter of an SEV-SNP launch", ConfigFilename)
			}
		case TEETDX:
			// A TD runs on the CPU model of the host, and its kernel is
			// measured by the firmware, not through kernel hashes.
			if config.CPUModel != "" || config.KernelHashes {
				return Output{}, fmt.Errorf("%s names parameters of an SEV-SNP launch for a TDX guest", ConfigFilename)
			}
			if config.MinMemoryMiB < 0 || config.MinMemoryMiB > 1<<24 {
				return Output{}, fmt.Errorf("%s has an invalid minimum memory size %d", ConfigFilename, config.MinMemoryMiB)
			}
		default:
			return Output{}, fmt.Errorf("%s is for the TEE %q, which cannot be launched", ConfigFilename, config.TEE)
		}
		files["kernel"], files["initrd"], files["cmdline"] = config.Kernel, config.Initrd, config.Cmdline
	default:
		return Output{}, fmt.Errorf("%s has an unknown boot method %q", ConfigFilename, config.Boot)
	}
	for field, name := range files {
		if name == "" || filepath.Base(name) != name || !filepath.IsLocal(name) {
			return Output{}, fmt.Errorf("%s names an invalid %s file %q", ConfigFilename, field, name)
		}
		if !listed[name] {
			return Output{}, fmt.Errorf("the %s file %s of %s is not listed in SHA256SUMS", field, name, ConfigFilename)
		}
	}
	if config.BootsDisk() {
		return Output{Dir: dir, Config: config}, nil
	}
	cmdline, err := os.ReadFile(filepath.Join(dir, config.Cmdline))
	if err != nil {
		return Output{}, fmt.Errorf("read %s: %w", config.Cmdline, err)
	}
	if bytes.ContainsAny(cmdline, "\n\r\x00") {
		return Output{}, fmt.Errorf("%s holds more than one line", config.Cmdline)
	}
	return Output{Dir: dir, Config: config, Cmdline: string(cmdline)}, nil
}

func listedFiles(dir string) (map[string]bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return nil, fmt.Errorf("read SHA256SUMS: %w", err)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if _, name, found := strings.Cut(line, "  "); found {
			listed[name] = true
		}
	}
	return listed, nil
}

// Mode says where the guest runs.
type Mode int

const (
	// ModeEmulate boots the guest as an ordinary virtual machine. Nothing
	// measures it; an emulator answers its report requests.
	ModeEmulate Mode = iota
	// ModeHost boots the guest in the TEE of the host.
	ModeHost
)

// Options are the parameters of a launch that do not change the measurement.
type Options struct {
	Mode Mode
	// KVM selects hardware virtualisation; ModeHost requires it.
	KVM bool
	// MemoryMiB is the guest memory.
	MemoryMiB int
	// RequestDisk is a request disk image to attach read-only, if any.
	RequestDisk string
	// EmulatorSocket is the Unix socket of the emulator, for ModeEmulate.
	EmulatorSocket string
	// CBitPos and ReducedPhysBits describe memory encryption on the host, for
	// ModeHost with SEV-SNP.
	CBitPos         int
	ReducedPhysBits int
	// QuoteGeneration is the address of the quote generation service of the
	// host, for ModeHost with TDX: unix:PATH or vsock:CID:PORT.
	QuoteGeneration string
}

// The quote generation service of Intel listens on a Unix socket or, as its
// packaged configuration sets it up, on a vsock port of the host.
const (
	QuoteGenerationUnixSocket = "/var/run/tdx-qgs/qgs.socket"
	QuoteGenerationVsock      = "vsock:2:4050"
)

// QuoteGenerationSocket parses unix:PATH or vsock:CID:PORT into the socket
// address that QEMU takes, as JSON.
func QuoteGenerationSocket(address string) (string, error) {
	kind, rest, _ := strings.Cut(address, ":")
	var socket map[string]string
	switch kind {
	case "unix":
		if !filepath.IsAbs(rest) {
			return "", fmt.Errorf("the quote generation socket %q needs an absolute path", address)
		}
		socket = map[string]string{"type": "unix", "path": rest}
	case "vsock":
		cid, port, found := strings.Cut(rest, ":")
		if !found || !isNumber(cid) || !isNumber(port) {
			return "", fmt.Errorf("the quote generation address %q is not vsock:CID:PORT", address)
		}
		socket = map[string]string{"type": "vsock", "cid": cid, "port": port}
	default:
		return "", fmt.Errorf("the quote generation address %q is neither unix:PATH nor vsock:CID:PORT", address)
	}
	encoded, err := json.Marshal(socket)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func isNumber(value string) bool {
	if value == "" || len(value) > 10 {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

// DefaultMemoryMiB is the guest memory when Options.MemoryMiB is zero.
const DefaultMemoryMiB = 2048

// QEMUArgs builds the arguments of qemu-system-x86_64 for the output.
func (output Output) QEMUArgs(options Options) ([]string, error) {
	memory := options.MemoryMiB
	if memory == 0 {
		memory = max(DefaultMemoryMiB, output.Config.MinMemoryMiB)
	}
	if memory < 256 {
		return nil, fmt.Errorf("guest memory of %d MiB is below 256 MiB", memory)
	}
	if memory < output.Config.MinMemoryMiB {
		return nil, fmt.Errorf("guest memory of %d MiB is below the %d MiB that the measurements of this output were computed for", memory, output.Config.MinMemoryMiB)
	}
	for name, path := range map[string]string{"request disk": options.RequestDisk, "emulator socket": options.EmulatorSocket} {
		if strings.Contains(path, ",") {
			return nil, fmt.Errorf("the %s path %q contains a comma, which QEMU cannot take", name, path)
		}
	}
	if strings.Contains(output.Dir, ",") {
		return nil, fmt.Errorf("the output directory %q contains a comma, which QEMU cannot take", output.Dir)
	}
	file := func(name string) string { return filepath.Join(output.Dir, name) }
	config := output.Config
	args := []string{"-nodefaults", "-no-reboot", "-display", "none", "-serial", "stdio"}
	switch options.Mode {
	case ModeEmulate:
		if options.EmulatorSocket == "" {
			return nil, errors.New("emulation needs the socket of the emulator")
		}
		accelerator, cpu := "tcg", "max"
		if options.KVM {
			accelerator, cpu = "kvm", "host"
		}
		args = append(args,
			"-machine", "q35,accel="+accelerator,
			"-cpu", cpu,
			"-smp", fmt.Sprint(config.VCPUs),
			"-m", fmt.Sprintf("%dM", memory),
			"-device", "virtio-serial-pci",
			"-chardev", "socket,id=teesta-emulator,path="+options.EmulatorSocket,
			"-device", "virtserialport,chardev=teesta-emulator,name=teesta.emulator",
		)
	case ModeHost:
		if config.BootsDisk() {
			return nil, errors.New("the output is a disk image for services that boot it with their own firmware; it has no launch parameters for the TEE of a host")
		}
		if !options.KVM {
			return nil, errors.New("a launch in the TEE of the host needs KVM")
		}
		if config.TEE == TEETDX {
			socket, err := QuoteGenerationSocket(options.QuoteGeneration)
			if err != nil {
				return nil, err
			}
			args = append(args,
				"-machine", "q35,accel=kvm,kernel-irqchip=split,confidential-guest-support=tdx0",
				"-cpu", "host",
				"-smp", fmt.Sprint(config.VCPUs),
				"-m", fmt.Sprintf("%dM", memory),
				"-object", `{"qom-type":"tdx-guest","id":"tdx0","quote-generation-socket":`+socket+`}`,
				"-bios", file(config.Firmware),
			)
			break
		}
		if options.CBitPos < 1 || options.CBitPos > 63 || options.ReducedPhysBits < 1 || options.ReducedPhysBits > 63 {
			return nil, fmt.Errorf("invalid memory encryption parameters: cbitpos %d, reduced-phys-bits %d", options.CBitPos, options.ReducedPhysBits)
		}
		guest := fmt.Sprintf("sev-snp-guest,id=sev0,cbitpos=%d,reduced-phys-bits=%d", options.CBitPos, options.ReducedPhysBits)
		if config.KernelHashes {
			guest += ",kernel-hashes=on"
		}
		args = append(args,
			"-machine", "q35,accel=kvm,confidential-guest-support=sev0,memory-backend=ram1",
			"-cpu", config.CPUModel,
			"-smp", fmt.Sprint(config.VCPUs),
			"-m", fmt.Sprintf("%dM", memory),
			"-object", fmt.Sprintf("memory-backend-memfd,id=ram1,size=%dM,share=true,prealloc=false", memory),
			"-object", guest,
			"-bios", file(config.Firmware),
		)
	default:
		return nil, fmt.Errorf("unknown launch mode %d", options.Mode)
	}
	if config.BootsDisk() {
		// The disk is read-only: a boot test leaves the artifact as it is.
		args = append(args,
			"-bios", file(config.Firmware),
			"-drive", "file="+file(config.Disk)+",format=raw,if=none,id=teesta-boot,readonly=on",
			"-device", "virtio-blk-pci,drive=teesta-boot,bootindex=0",
		)
	} else {
		args = append(args,
			"-kernel", file(config.Kernel),
			"-initrd", file(config.Initrd),
			"-append", output.Cmdline,
		)
	}
	if options.RequestDisk != "" {
		args = append(args,
			"-drive", "file="+options.RequestDisk+",format=raw,if=none,id=teesta-request,readonly=on",
			"-device", "virtio-blk-pci,drive=teesta-request",
		)
	}
	return args, nil
}

// Run starts QEMU and returns what the guest wrote to its console. The
// console is also copied to the writer as it arrives. The context ends the
// guest.
func Run(ctx context.Context, qemu string, args []string, console io.Writer) ([]byte, error) {
	var captured lockedBuffer
	var diagnostics bytes.Buffer
	command := exec.CommandContext(ctx, qemu, args...)
	command.Stdout = io.MultiWriter(&captured, console)
	command.Stderr = &diagnostics
	err := command.Run()
	if err != nil {
		if ctx.Err() != nil {
			return captured.Bytes(), ctx.Err()
		}
		detail := strings.TrimSpace(diagnostics.String())
		if detail == "" {
			detail = err.Error()
		}
		return captured.Bytes(), fmt.Errorf("QEMU failed: %s", detail)
	}
	return captured.Bytes(), nil
}

type lockedBuffer struct {
	mutex  sync.Mutex
	buffer bytes.Buffer
}

func (buffer *lockedBuffer) Write(data []byte) (int, error) {
	buffer.mutex.Lock()
	defer buffer.mutex.Unlock()
	return buffer.buffer.Write(data)
}

func (buffer *lockedBuffer) Bytes() []byte {
	buffer.mutex.Lock()
	defer buffer.mutex.Unlock()
	return append([]byte(nil), buffer.buffer.Bytes()...)
}
