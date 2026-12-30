//go:build !windows

package app

import (
	"os"
	"path/filepath"
)

func observationExecutablePath() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(executable)
}
