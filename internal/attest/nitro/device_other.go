//go:build !(linux && (amd64 || arm64))

package nitro

import "errors"

func openDevice() (Device, error) {
	return nil, errors.New("a Nitro Enclave runs Linux on x86-64 or arm64")
}
