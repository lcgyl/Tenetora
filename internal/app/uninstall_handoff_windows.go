//go:build windows

package app

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/maintenance"
	"io"
)

func runNativeUninstallWorker(ctx context.Context, args []string, stdout, stderr io.Writer) (bool, int) {
	if len(args) == 0 || args[0] != "__native-uninstall-worker" {
		return false, 0
	}
	if len(args) != 5 {
		return true, setupRuntimeError(stdout, stderr, true, errors.New("invalid private uninstall continuation arguments"))
	}
	result, err := maintenance.RunWindowsUninstallHandoff(ctx, args[1], args[2], args[3], args[4])
	payload := struct {
		maintenance.UninstallResult
		Error string `json:"error,omitempty"`
	}{UninstallResult: result}
	if err != nil {
		payload.Error = err.Error()
	}
	if e := json.NewEncoder(stdout).Encode(payload); e != nil || err != nil {
		return true, 1
	}
	return true, 0
}
