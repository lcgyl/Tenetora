package safeio

import (
	"context"
	"io/fs"
)

type mutationOperation uint8

const (
	privateDirectoryOperation mutationOperation = iota + 1
	privateLockOperation
	privatePublicationOperation
	retainedPublicationOperation
	authoredReplacementOperation
)

func operationSupported(ctx context.Context, operation mutationOperation, mode fs.FileMode) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	return platformOperationSupported(operation, mode)
}
