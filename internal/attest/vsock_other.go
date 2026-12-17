//go:build !linux

package attest

import (
	"context"
	"errors"
	"io"
)

var errNoVsock = errors.New("vsock sockets are available on Linux only")

// VsockAvailable reports whether this machine has vsock sockets.
func VsockAvailable() bool { return false }

// DialVsock connects to a vsock port of another machine.
func DialVsock(context.Context, uint32, uint32) (io.ReadWriteCloser, error) {
	return nil, errNoVsock
}

// VsockListener accepts vsock connections on one port of this machine.
type VsockListener struct{}

// ListenVsock listens on a vsock port for connections from any machine.
func ListenVsock(uint32) (*VsockListener, error) { return nil, errNoVsock }

// Accept waits for one connection.
func (*VsockListener) Accept(context.Context) (io.ReadWriteCloser, uint32, error) {
	return nil, 0, errNoVsock
}

func (*VsockListener) Close() error { return nil }
