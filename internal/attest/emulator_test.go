package attest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEmulatorMessageFraming(t *testing.T) {
	var buffer bytes.Buffer
	request := EmulatorRequest{TEE: "sev-snp", ReportData: bytes.Repeat([]byte{7}, 64)}
	if err := WriteEmulatorMessage(&buffer, request); err != nil {
		t.Fatal(err)
	}
	if err := WriteEmulatorMessage(&buffer, EmulatorResponse{Error: "second"}); err != nil {
		t.Fatal(err)
	}
	var decoded EmulatorRequest
	if err := ReadEmulatorMessage(&buffer, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.TEE != "sev-snp" || !bytes.Equal(decoded.ReportData, request.ReportData) {
		t.Fatalf("decoded request = %#v", decoded)
	}
	var response EmulatorResponse
	if err := ReadEmulatorMessage(&buffer, &response); err != nil || response.Error != "second" {
		t.Fatalf("second message = %#v, %v", response, err)
	}
	for name, frame := range map[string][]byte{
		"empty":       nil,
		"zero length": {0, 0, 0, 0},
		"too long":    {0xff, 0xff, 0xff, 0xff},
		"truncated":   {0, 0, 0, 9, '{'},
		"not JSON":    {0, 0, 0, 3, 'a', 'b', 'c'},
	} {
		if err := ReadEmulatorMessage(bytes.NewReader(frame), &response); err == nil {
			t.Errorf("%s frame was accepted", name)
		}
	}
}

func TestFindEmulatorPortByItsName(t *testing.T) {
	root := t.TempDir()
	previousPorts, previousDevices := virtioPortsDir, deviceDir
	virtioPortsDir, deviceDir = filepath.Join(root, "ports"), filepath.Join(root, "dev")
	t.Cleanup(func() { virtioPortsDir, deviceDir = previousPorts, previousDevices })

	if _, found := FindEmulatorPort(); found {
		t.Fatal("a port was found without any virtio-serial port")
	}
	for port, name := range map[string]string{"vport0p1": "org.qemu.guest_agent.0", "vport0p2": EmulatorPortName, "vport0p3": EmulatorPortName} {
		if err := os.MkdirAll(filepath.Join(virtioPortsDir, port), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(virtioPortsDir, port, "name"), []byte(name+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(deviceDir, 0755); err != nil {
		t.Fatal(err)
	}
	// vport0p2 has the name but no device node; vport0p3 has both.
	if err := os.WriteFile(filepath.Join(deviceDir, "vport0p1"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, found := FindEmulatorPort(); found {
		t.Fatal("a port without a device node was found")
	}
	if err := os.WriteFile(filepath.Join(deviceDir, "vport0p3"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if port, found := FindEmulatorPort(); !found || port != filepath.Join(deviceDir, "vport0p3") {
		t.Fatalf("FindEmulatorPort() = %q, %t", port, found)
	}
}

// emulatorPipe replaces the device node of the port with one end of a pipe
// and returns the other end, where a test plays the emulator.
func emulatorPipe(t *testing.T) net.Conn {
	t.Helper()
	guest, host := net.Pipe()
	previous := openEmulatorPort
	openEmulatorPort = func(string) (io.ReadWriteCloser, error) { return guest, nil }
	t.Cleanup(func() {
		openEmulatorPort = previous
		_ = host.Close()
	})
	return host
}

func TestCollectFromEmulator(t *testing.T) {
	binding := [64]byte{1, 2, 3}
	host := emulatorPipe(t)
	go func() {
		var request EmulatorRequest
		if err := ReadEmulatorMessage(host, &request); err != nil {
			return
		}
		_ = WriteEmulatorMessage(host, EmulatorResponse{Report: append([]byte(request.TEE+":"), request.ReportData...), Endorsements: [][]byte{{9}}})
	}()
	report, endorsements, err := CollectFromEmulator(context.Background(), "port", "sev-snp", binding)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(report, append([]byte("sev-snp:"), binding[:]...)) || len(endorsements) != 1 {
		t.Fatalf("report = %x, endorsements = %x", report, endorsements)
	}
}

func TestCollectFromEmulatorReportsRefusalsAndFailures(t *testing.T) {
	for name, item := range map[string]struct {
		response EmulatorResponse
		want     string
	}{
		"refusal":   {EmulatorResponse{Error: "this emulator signs tdx evidence"}, "the emulator refused the request: this emulator signs tdx evidence"},
		"no report": {EmulatorResponse{}, "the emulator returned no report"},
	} {
		t.Run(name, func(t *testing.T) {
			host := emulatorPipe(t)
			go func() {
				var request EmulatorRequest
				if err := ReadEmulatorMessage(host, &request); err == nil {
					_ = WriteEmulatorMessage(host, item.response)
				}
			}()
			if _, _, err := CollectFromEmulator(context.Background(), "port", "sev-snp", [64]byte{}); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}

	t.Run("closed port", func(t *testing.T) {
		host := emulatorPipe(t)
		_ = host.Close()
		if _, _, err := CollectFromEmulator(context.Background(), "port", "sev-snp", [64]byte{}); err == nil {
			t.Fatal("collection through a closed port succeeded")
		}
	})

	t.Run("silent emulator", func(t *testing.T) {
		host := emulatorPipe(t)
		go func() { _, _ = io.Copy(io.Discard, host) }()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if _, _, err := CollectFromEmulator(ctx, "port", "sev-snp", [64]byte{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want a deadline error", err)
		}
	})

	t.Run("missing port", func(t *testing.T) {
		if _, _, err := CollectFromEmulator(context.Background(), filepath.Join(t.TempDir(), "missing"), "sev-snp", [64]byte{}); err == nil || !strings.Contains(err.Error(), "open emulator port") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := CollectFromEmulator(ctx, "port", "sev-snp", [64]byte{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
	})
}
