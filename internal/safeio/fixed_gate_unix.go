//go:build darwin || linux

package safeio

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"
)

func nativeFixedGate(ctx context.Context, directory *os.Root, exclusive bool) (func() error, error) {
	file, err := directory.Open(".")
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_SH | syscall.LOCK_NB
	if exclusive {
		mode = syscall.LOCK_EX | syscall.LOCK_NB
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err = ctx.Err(); err != nil {
			return nil, errors.Join(err, file.Close())
		}
		err = syscall.Flock(int(file.Fd()), mode)
		if err == nil {
			var once sync.Once
			var completed error
			return func() error {
				once.Do(func() { completed = errors.Join(syscall.Flock(int(file.Fd()), syscall.LOCK_UN), file.Close()) })
				return gateCompletionError(completed)
			}, nil
		}
		if !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.Join(err, file.Close())
		}
		if time.Now().After(deadline) {
			return nil, errors.Join(ErrFixedBusy, file.Close())
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(ctx.Err(), file.Close())
		case <-time.After(time.Millisecond * 5):
		}
	}
}
