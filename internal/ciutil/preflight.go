package ciutil

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type Requirement struct {
	Name  string
	Check func(context.Context) error
	Fix   string
}

func CheckRequirements(ctx context.Context, requirements ...Requirement) error {
	var failures []string
	for _, requirement := range requirements {
		if requirement.Check == nil {
			failures = append(failures, fmt.Sprintf("%s: no check is configured", requirement.Name))
			continue
		}
		if err := requirement.Check(ctx); err != nil {
			detail := err.Error()
			if requirement.Fix != "" {
				detail += "; " + requirement.Fix
			}
			failures = append(failures, fmt.Sprintf("%s: %s", requirement.Name, detail))
		}
	}
	if len(failures) == 0 {
		return nil
	}
	return fmt.Errorf("required prerequisites are unavailable:\n- %s", strings.Join(failures, "\n- "))
}

func DockerRequirement() Requirement {
	return Requirement{
		Name: "Docker",
		Check: func(ctx context.Context) error {
			_, err := CheckDocker(ctx)
			return err
		},
		Fix: "install Docker and start its daemon",
	}
}

// DefaultQEMU is the QEMU binary that boots x86-64 guests.
const DefaultQEMU = "qemu-system-x86_64"

func CheckQEMU(ctx context.Context) (string, error) {
	_, version, err := CheckQEMUExecutable(ctx, DefaultQEMU)
	return version, err
}

// CheckQEMUExecutable finds the QEMU binary by name or path and returns its
// path and version.
func CheckQEMUExecutable(ctx context.Context, name string) (string, string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", "", fmt.Errorf("QEMU is unavailable: `%s` was not found on PATH", name)
	}
	output, err := exec.CommandContext(ctx, path, "-version").CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if detail == "" {
			detail = err.Error()
		}
		return "", "", fmt.Errorf("QEMU is unavailable: %s", detail)
	}
	lines := strings.SplitN(strings.TrimSpace(string(output)), "\n", 2)
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "QEMU emulator version ") {
		return "", "", fmt.Errorf("QEMU is unavailable: unexpected version output %q", strings.TrimSpace(string(output)))
	}
	version := strings.TrimPrefix(lines[0], "QEMU emulator version ")
	if index := strings.IndexAny(version, " (\t"); index >= 0 {
		version = version[:index]
	}
	if version == "" {
		return "", "", fmt.Errorf("QEMU is unavailable: version output contains no version")
	}
	return path, version, nil
}

// QEMUHasObject reports whether the QEMU binary offers an object type, for
// example the confidential guest object of a TEE.
func QEMUHasObject(ctx context.Context, qemu, object string) (bool, error) {
	output, err := exec.CommandContext(ctx, qemu, "-object", "help").CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if detail == "" {
			detail = err.Error()
		}
		return false, fmt.Errorf("list the object types of QEMU: %s", detail)
	}
	for _, line := range strings.Split(string(output), "\n") {
		if strings.TrimSpace(line) == object {
			return true, nil
		}
	}
	return false, nil
}

func KVMStatus() (bool, string) {
	return kvmStatus("/dev/kvm")
}

func kvmStatus(path string) (bool, string) {
	info, err := os.Stat(path)
	if err != nil {
		return false, fmt.Sprintf("KVM is unavailable: %s", err)
	}
	if info.Mode()&os.ModeDevice == 0 {
		return false, fmt.Sprintf("KVM is unavailable: %s is not a device", path)
	}
	device, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false, fmt.Sprintf("KVM is unavailable: %s", err)
	}
	if err := device.Close(); err != nil {
		return false, fmt.Sprintf("KVM is unavailable: close device: %s", err)
	}
	return true, "KVM is available"
}
