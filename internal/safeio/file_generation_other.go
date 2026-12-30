//go:build !linux

package safeio

import "os"

func retainedFileGeneration(_ *os.File) (string, error) {
	return "", nil
}
