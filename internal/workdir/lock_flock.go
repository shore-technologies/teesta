//go:build linux || darwin

package workdir

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Lock takes the lock with the given name in the directory of the working
// files and returns the function that gives it back. One command holds it at
// a time; another one waits for it, calls waiting once when it has to, and
// stops when the context ends. The lock is a lock of the operating system on
// a file of that name: it ends with the command that holds it, also one that
// was killed, and the file stays. On a file system without such locks the
// command goes on as one that runs alone.
func Lock(ctx context.Context, directory, name string, waiting func()) (func(), error) {
	file, err := os.OpenFile(filepath.Join(directory, name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	announced := false
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
				_ = file.Close()
			}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			_ = file.Close()
			return func() {}, nil
		}
		if !announced && waiting != nil {
			waiting()
			announced = true
		}
		select {
		case <-ctx.Done():
			_ = file.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
