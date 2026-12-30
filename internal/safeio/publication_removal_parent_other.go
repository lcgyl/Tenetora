//go:build !windows

package safeio

import (
	"context"
	"os"
)

func checkRemovalParentProfile(_ context.Context, root *os.Root, expectedID string, _ RemovalProof) error {
	return checkPrivateRemovalDirectory(root, expectedID)
}
