package app

import (
	"context"
	"errors"
	"io"
)

// readOwnedInput owns one bounded protocol frame, including its input handle.
// Native pipe preparation supports cancellation and joins the OS read on Close.
// Custom non-file readers must support Close
// interrupting Read (for example io.Pipe); callers do not retain this handle.
func readOwnedInput(ctx context.Context, original io.ReadCloser, limit int64) ([]byte, error) {
	if original == nil || limit <= 0 {
		return nil, errors.New("invalid owned input")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	input, err := prepareInput(original)
	if err != nil {
		original.Close()
		return nil, err
	}
	finished, watcherDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			input.Close()
		case <-finished:
		}
	}()
	content, readErr := io.ReadAll(io.LimitReader(input, limit+1))
	close(finished)
	<-watcherDone
	closeErr := input.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return content, nil
}
