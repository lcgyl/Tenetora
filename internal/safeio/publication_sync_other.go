//go:build !windows

package safeio

import "context"

func syncPublicationVersion(ctx context.Context, held *fixedInput, fence func() error) (func() error, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if held == nil || fence == nil {
		return nil, nil, ErrChanged
	}
	if err := fence(); err != nil {
		return nil, nil, err
	}
	if err := syncHeldPublication(held.file); err != nil {
		return nil, nil, err
	}
	return nil, nil, fence()
}
