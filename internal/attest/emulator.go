package attest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EmulatorPortName is the name of the virtio-serial port through which a
// host-side emulator answers report requests of a guest that runs outside a
// TEE. Evidence that comes through it is signed by a test-only chain.
const EmulatorPortName = "teesta.emulator"

const maxEmulatorMessage = 16 << 20

// EmulatorRequest asks the emulator for a report of one TEE.
type EmulatorRequest struct {
	TEE        string `json:"tee"`
	ReportData []byte `json:"reportData"`
}

// EmulatorResponse carries the report, or the reason why there is none.
type EmulatorResponse struct {
	Report       []byte   `json:"report,omitempty"`
	Endorsements [][]byte `json:"endorsements,omitempty"`
	Error        string   `json:"error,omitempty"`
}

// WriteEmulatorMessage writes one message of the emulator port protocol: a
// 4-byte big-endian length and a JSON document.
func WriteEmulatorMessage(writer io.Writer, message any) error {
	body, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("encode emulator message: %w", err)
	}
	if len(body) > maxEmulatorMessage {
		return fmt.Errorf("emulator message exceeds %d bytes", maxEmulatorMessage)
	}
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(body)))
	copy(frame[4:], body)
	if _, err := writer.Write(frame); err != nil {
		return fmt.Errorf("write emulator message: %w", err)
	}
	return nil
}

// ReadEmulatorMessage reads one message of the emulator port protocol.
func ReadEmulatorMessage(reader io.Reader, message any) error {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return fmt.Errorf("read emulator message length: %w", err)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maxEmulatorMessage {
		return fmt.Errorf("emulator message length %d is outside 1 to %d bytes", size, maxEmulatorMessage)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(reader, body); err != nil {
		return fmt.Errorf("read emulator message: %w", err)
	}
	if err := json.Unmarshal(body, message); err != nil {
		return fmt.Errorf("decode emulator message: %w", err)
	}
	return nil
}

// virtioPortsDir lists the virtio-serial ports of the machine; deviceDir
// holds their device nodes. Tests replace both.
var (
	virtioPortsDir = "/sys/class/virtio-ports"
	deviceDir      = "/dev"
)

// FindEmulatorPort returns the device node of the emulator port, if the
// machine has one.
func FindEmulatorPort() (string, bool) {
	entries, err := os.ReadDir(virtioPortsDir)
	if err != nil {
		return "", false
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		label, err := os.ReadFile(filepath.Join(virtioPortsDir, name, "name"))
		if err != nil || strings.TrimSpace(string(label)) != EmulatorPortName {
			continue
		}
		device := filepath.Join(deviceDir, name)
		if _, err := os.Stat(device); err != nil {
			continue
		}
		return device, true
	}
	return "", false
}

// openEmulatorPort opens the device node of the port. Tests replace it.
var openEmulatorPort = func(path string) (io.ReadWriteCloser, error) {
	return os.OpenFile(path, os.O_RDWR, 0)
}

// CollectFromEmulator asks the emulator behind the port for a report of the
// TEE that binds the given report data.
func CollectFromEmulator(ctx context.Context, port, tee string, binding [64]byte) ([]byte, [][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	connection, err := openEmulatorPort(port)
	if err != nil {
		return nil, nil, fmt.Errorf("open emulator port: %w", err)
	}
	defer connection.Close()
	type result struct {
		response EmulatorResponse
		err      error
	}
	done := make(chan result, 1)
	go func() {
		var response EmulatorResponse
		err := WriteEmulatorMessage(connection, EmulatorRequest{TEE: tee, ReportData: binding[:]})
		if err == nil {
			err = ReadEmulatorMessage(connection, &response)
		}
		done <- result{response, err}
	}()
	select {
	case <-ctx.Done():
		// Closing the port unblocks the exchange.
		_ = connection.Close()
		return nil, nil, ctx.Err()
	case outcome := <-done:
		if outcome.err != nil {
			return nil, nil, outcome.err
		}
		if outcome.response.Error != "" {
			return nil, nil, fmt.Errorf("the emulator refused the request: %s", outcome.response.Error)
		}
		if len(outcome.response.Report) == 0 {
			return nil, nil, errors.New("the emulator returned no report")
		}
		return outcome.response.Report, outcome.response.Endorsements, nil
	}
}
