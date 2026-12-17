//go:build !linux

package nitrotpm

import (
	"errors"
	"io"
)

func openDevice(path string) (io.ReadWriteCloser, error) {
	return nil, errors.New("an EC2 instance with a NitroTPM is reached through the TPM devices of Linux")
}
