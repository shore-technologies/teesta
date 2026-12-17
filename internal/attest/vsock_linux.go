//go:build linux

package attest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// VsockAvailable reports whether this machine has vsock sockets.
func VsockAvailable() bool {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}

func vsockFile(fd int, name string) (*os.File, error) {
	// A non-blocking descriptor is served by the runtime poller, so a Close
	// from another goroutine ends a blocked Read.
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// DialVsock connects to a vsock port of another machine: CID 3 is the parent
// of a Nitro Enclave, CID 2 the host of a virtual machine. It tries again
// until the context ends when nothing listens yet.
func DialVsock(ctx context.Context, cid, port uint32) (io.ReadWriteCloser, error) {
	for {
		fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("this machine has no vsock sockets: %w", err)
		}
		err = unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: port})
		if err == nil {
			return vsockFile(fd, fmt.Sprintf("vsock:%d:%d", cid, port))
		}
		_ = unix.Close(fd)
		if !errors.Is(err, unix.ECONNREFUSED) && !errors.Is(err, unix.ECONNRESET) && !errors.Is(err, unix.ETIMEDOUT) && !errors.Is(err, unix.EINTR) {
			return nil, fmt.Errorf("connect to vsock %d:%d: %w", cid, port, err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("connect to vsock %d:%d: %w", cid, port, err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// VsockListener accepts vsock connections on one port of this machine.
type VsockListener struct {
	fd   int
	once sync.Once
}

// ListenVsock listens on a vsock port for connections from any machine.
func ListenVsock(port uint32) (*VsockListener, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("this machine has no vsock sockets: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind vsock port %d: %w", port, err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("listen on vsock port %d: %w", port, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &VsockListener{fd: fd}, nil
}

// Accept waits for one connection and returns it with the CID of the machine
// that opened it. The context ends the wait.
func (listener *VsockListener) Accept(ctx context.Context) (io.ReadWriteCloser, uint32, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		// The wait is in short steps, because nothing wakes an accept on a
		// listening vsock socket when the context ends.
		ready, err := unix.Poll([]unix.PollFd{{Fd: int32(listener.fd), Events: unix.POLLIN}}, 200)
		if errors.Is(err, unix.EINTR) || (err == nil && ready == 0) {
			continue
		}
		if err != nil {
			return nil, 0, fmt.Errorf("wait for a vsock connection: %w", err)
		}
		fd, address, err := unix.Accept4(listener.fd, unix.SOCK_CLOEXEC)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return nil, 0, fmt.Errorf("accept a vsock connection: %w", err)
		}
		var peer uint32
		if vm, ok := address.(*unix.SockaddrVM); ok {
			peer = vm.CID
		}
		connection, err := vsockFile(fd, fmt.Sprintf("vsock:%d", peer))
		return connection, peer, err
	}
}

func (listener *VsockListener) Close() error {
	var err error
	listener.once.Do(func() { err = unix.Close(listener.fd) })
	return err
}
