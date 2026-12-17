//go:build linux && (amd64 || arm64)

package nitro

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// ioctlRaw is NSM_IOCTL_RAW of include/uapi/linux/nsm.h,
// _IOWR(NSM_MAGIC, 0x0, struct nsm_raw): magic 0x0A, number 0 and a struct
// of 32 bytes.
const ioctlRaw = 0xc0200a00

// rawMessage is struct nsm_raw: the address and the length of the request
// buffer, then those of the response buffer. The driver sets the length of
// the response.
type rawMessage struct {
	requestAddress  uint64
	requestLength   uint64
	responseAddress uint64
	responseLength  uint64
}

type nsmDevice struct {
	file *os.File
}

func openDevice() (Device, error) {
	info, err := os.Stat(devicePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s does not exist", devicePath)
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return nil, fmt.Errorf("%s is not a character device", devicePath)
	}
	file, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &nsmDevice{file: file}, nil
}

func (device *nsmDevice) Exchange(request []byte) ([]byte, error) {
	if len(request) == 0 || len(request) > RequestMaxSize {
		return nil, fmt.Errorf("an NSM request must be between 1 and %d bytes, got %d", RequestMaxSize, len(request))
	}
	response := make([]byte, ResponseMaxSize)
	// The kernel reads the addresses of the buffers from the message, where
	// the garbage collector does not see them.
	var pinner runtime.Pinner
	pinner.Pin(&request[0])
	pinner.Pin(&response[0])
	defer pinner.Unpin()
	message := rawMessage{
		requestAddress:  uint64(uintptr(unsafe.Pointer(&request[0]))),
		requestLength:   uint64(len(request)),
		responseAddress: uint64(uintptr(unsafe.Pointer(&response[0]))),
		responseLength:  uint64(len(response)),
	}
	connection, err := device.file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var errno syscall.Errno
	if err := connection.Control(func(descriptor uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, descriptor, ioctlRaw, uintptr(unsafe.Pointer(&message)))
	}); err != nil {
		return nil, err
	}
	if errno != 0 {
		return nil, fmt.Errorf("ioctl of %s: %w", devicePath, errno)
	}
	if message.responseLength > uint64(len(response)) {
		return nil, fmt.Errorf("the NSM driver reports a response of %d bytes in a buffer of %d", message.responseLength, len(response))
	}
	return response[:message.responseLength], nil
}

func (device *nsmDevice) Close() error {
	return device.file.Close()
}
