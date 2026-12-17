package emulate

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"github.com/shore-technologies/teesta/internal/attest"
)

// Signer answers the report requests of one guest. It signs evidence of one
// TEE only, with the measurements that the build recorded for the image that
// the emulator booted.
type Signer struct {
	tee   string
	sign  func(reportData [64]byte) ([]byte, error)
	mutex sync.Mutex
	count int
}

// NewSNPSigner returns a signer of SEV-SNP reports that state the given
// launch digest, in hexadecimal as measurements.json records it.
func NewSNPSigner(chain *SNPChain, launchDigest string) (*Signer, error) {
	measurement, err := hex.DecodeString(launchDigest)
	if err != nil {
		return nil, errors.New("the recorded LAUNCH_DIGEST is not hexadecimal")
	}
	if _, err := chain.SignReport(measurement, [64]byte{}); err != nil {
		return nil, err
	}
	return &Signer{
		tee: "sev-snp",
		sign: func(reportData [64]byte) ([]byte, error) {
			return chain.SignReport(measurement, reportData)
		},
	}, nil
}

// NewTDXSigner returns a signer of TDX quotes that state the given
// measurements.
func NewTDXSigner(chain *TDXChain, measurements TDXMeasurements) (*Signer, error) {
	if _, err := chain.SignQuote(measurements, [64]byte{}); err != nil {
		return nil, err
	}
	return &Signer{tee: "tdx", sign: chain.Respond(measurements)}, nil
}

// Reports is the number of reports that the signer has issued.
func (signer *Signer) Reports() int {
	signer.mutex.Lock()
	defer signer.mutex.Unlock()
	return signer.count
}

// Respond answers one request.
func (signer *Signer) Respond(request attest.EmulatorRequest) attest.EmulatorResponse {
	if request.TEE != signer.tee {
		return attest.EmulatorResponse{Error: fmt.Sprintf("this emulator signs %s evidence, not %q", signer.tee, request.TEE)}
	}
	if len(request.ReportData) != 64 {
		return attest.EmulatorResponse{Error: fmt.Sprintf("report data must be 64 bytes, got %d", len(request.ReportData))}
	}
	var reportData [64]byte
	copy(reportData[:], request.ReportData)
	report, err := signer.sign(reportData)
	if err != nil {
		return attest.EmulatorResponse{Error: err.Error()}
	}
	signer.mutex.Lock()
	signer.count++
	signer.mutex.Unlock()
	return attest.EmulatorResponse{Report: report}
}

// Listen creates the Unix socket that QEMU connects the emulator port of the
// guest to. The socket is accessible to its owner only.
func Listen(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove the stale emulator socket: %w", err)
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("create the emulator socket: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("restrict the emulator socket: %w", err)
	}
	return listener, nil
}

// Serve answers requests on every connection of the listener until the
// context ends. It closes the listener.
func (signer *Signer) Serve(ctx context.Context, listener net.Listener) {
	var connections sync.WaitGroup
	var mutex sync.Mutex
	open := map[net.Conn]struct{}{}
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		_ = listener.Close()
		mutex.Lock()
		for connection := range open {
			_ = connection.Close()
		}
		mutex.Unlock()
	}()
	for {
		connection, err := listener.Accept()
		if err != nil {
			break
		}
		mutex.Lock()
		open[connection] = struct{}{}
		mutex.Unlock()
		connections.Add(1)
		go func() {
			defer connections.Done()
			defer func() {
				mutex.Lock()
				delete(open, connection)
				mutex.Unlock()
				_ = connection.Close()
			}()
			signer.serveConnection(connection)
		}()
	}
	close(stop)
	connections.Wait()
}

func (signer *Signer) serveConnection(connection io.ReadWriter) {
	for {
		var request attest.EmulatorRequest
		if err := attest.ReadEmulatorMessage(connection, &request); err != nil {
			return
		}
		if err := attest.WriteEmulatorMessage(connection, signer.Respond(request)); err != nil {
			return
		}
	}
}
