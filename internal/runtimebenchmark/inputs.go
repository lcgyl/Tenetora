package runtimebenchmark

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func strongBenchmarkInputError(err error) bool {
	for _, strong := range []error{safeio.ErrChanged, safeio.ErrFixedConflict, safeio.ErrFixedBusy, safeio.ErrFixedFinalizerRequired, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, strong) {
			return true
		}
	}
	return false
}

func benchmarkInputMissing(err error) bool {
	if !errors.Is(err, fs.ErrNotExist) || errors.Is(err, safeio.ErrFixedPending) || strongBenchmarkInputError(err) {
		return false
	}
	_, fixed := safeio.FixedOutcomeFromError(err)
	return !fixed
}

func benchmarkInputPending(err error) bool {
	return errors.Is(err, safeio.ErrFixedPending) && !strongBenchmarkInputError(err)
}
