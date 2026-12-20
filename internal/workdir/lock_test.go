//go:build linux || darwin

package workdir

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLockIsHeldByOneCommandAtATime(t *testing.T) {
	directory := t.TempDir()
	const holders = 8
	var inside, overlaps, waited atomic.Int32
	var group sync.WaitGroup
	for range holders {
		group.Add(1)
		go func() {
			defer group.Done()
			release, err := Lock(context.Background(), directory, "packer.lock", func() { waited.Add(1) })
			if err != nil {
				t.Error(err)
				return
			}
			if inside.Add(1) != 1 {
				overlaps.Add(1)
			}
			time.Sleep(20 * time.Millisecond)
			inside.Add(-1)
			release()
		}()
	}
	group.Wait()
	if overlaps.Load() != 0 {
		t.Errorf("%d holders had the lock together with another", overlaps.Load())
	}
	if waited.Load() == 0 {
		t.Errorf("no holder was told that it waits")
	}
	// The lock is a file that stays and holds nothing.
	if info, err := os.Stat(filepath.Join(directory, "packer.lock")); err != nil || info.Size() != 0 || info.Mode().Perm() != 0600 {
		t.Errorf("the lock file: %v, %v", info, err)
	}
}

func TestLockStopsWaitingWhenTheCommandIsInterrupted(t *testing.T) {
	directory := t.TempDir()
	release, err := Lock(context.Background(), directory, "packer.lock", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := Lock(ctx, directory, "packer.lock", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a command that waits for a held lock was not stopped: %v", err)
	}
	// Given back, the lock is free for the next command, and giving it
	// back twice does no harm.
	release()
	release()
	again, err := Lock(context.Background(), directory, "packer.lock", nil)
	if err != nil {
		t.Fatal(err)
	}
	again()
	// A directory that does not exist is an error, not a lock.
	if _, err := Lock(context.Background(), filepath.Join(directory, "absent"), "packer.lock", nil); err == nil {
		t.Errorf("a lock in a directory that does not exist was taken")
	}
}
