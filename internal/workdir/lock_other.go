//go:build !linux && !darwin

package workdir

import "context"

// Lock is a lock between the commands that share the directory of the
// working files on Linux and macOS, the systems that TEESTA is released for.
// Elsewhere a command goes on as one that runs alone.
func Lock(context.Context, string, string, func()) (func(), error) {
	return func() {}, nil
}
