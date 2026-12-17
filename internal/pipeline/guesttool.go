package pipeline

import (
	"debug/elf"
	"fmt"
	"path/filepath"
	"regexp"
)

const ReleasesURL = "https://github.com/shore-technologies/teesta/releases"

var guestToolPattern = regexp.MustCompile(`^teesta-linux-(amd64|arm64)$`)

// A guest_tool value is the name of the TEESTA release asset that the images
// of a target carry as their guest tool. It names the guest architecture.
func GuestToolArch(asset string) (string, error) {
	match := guestToolPattern.FindStringSubmatch(asset)
	if match == nil {
		return "", fmt.Errorf("unsupported guest_tool %q; expected teesta-linux-amd64 or teesta-linux-arm64", asset)
	}
	return match[1], nil
}

// SelfGuestTool returns the path of the running executable when it can serve
// as the guest tool: a statically linked Linux binary for the guest.
func SelfGuestTool(asset, goos, goarch, executable string) (string, error) {
	guestArch, err := GuestToolArch(asset)
	if err != nil {
		return "", err
	}
	if goos != "linux" || goarch != guestArch {
		return "", fmt.Errorf("it is built for %s/%s and the guest runs linux/%s", goos, goarch, guestArch)
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return "", fmt.Errorf("its path cannot be resolved: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("its path cannot be resolved: %w", err)
	}
	if err := CheckStaticBinary(resolved, guestArch); err != nil {
		return "", err
	}
	return resolved, nil
}

// The guest images carry no dynamic loader or C library, so a dynamically
// linked binary would not start.
func CheckStaticBinary(path, goarch string) error {
	machines := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}
	machine, ok := machines[goarch]
	if !ok {
		return fmt.Errorf("unsupported guest architecture %q", goarch)
	}
	file, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("it is not an ELF executable: %w", err)
	}
	defer file.Close()
	if file.Class != elf.ELFCLASS64 || file.Machine != machine {
		return fmt.Errorf("it is an ELF binary for %s and the guest runs linux/%s", file.Machine, goarch)
	}
	for _, program := range file.Progs {
		if program.Type == elf.PT_INTERP {
			return fmt.Errorf("it is dynamically linked and the guest has no dynamic loader; build it with CGO_ENABLED=0")
		}
	}
	return nil
}
