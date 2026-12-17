//go:build linux

package nitrotpm

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// tpmDevice is an open TPM device. It is read and written with blocking
// system calls, so that a write returns when the TPM has executed the
// command and the read that follows returns the response. The os package
// may put a device that can be polled into non-blocking mode, in which the
// TPM devices answer a read with nothing until the response is there.
type tpmDevice struct {
	descriptor int
}

// openDevice opens a TPM device when it exists.
func openDevice(path string) (io.ReadWriteCloser, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return nil, fmt.Errorf("%s is not a character device", path)
	}
	for {
		descriptor, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		return &tpmDevice{descriptor: descriptor}, nil
	}
}

func (device *tpmDevice) Write(command []byte) (int, error) {
	for {
		written, err := syscall.Write(device.descriptor, command)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		return written, nil
	}
}

func (device *tpmDevice) Read(response []byte) (int, error) {
	for {
		length, err := syscall.Read(device.descriptor, response)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if length == 0 {
			return 0, io.EOF
		}
		return length, nil
	}
}

func (device *tpmDevice) Close() error {
	return syscall.Close(device.descriptor)
}
