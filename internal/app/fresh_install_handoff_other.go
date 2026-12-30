//go:build !windows

package app

import (
	"context"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installplan"
)

func resumeFreshLocalHandoff(ctx context.Context, options installplan.Options, directory, manifest string, maintainPATH bool, shell, lang string, prior installmachine.Result, priorErr error) (installmachine.Result, error) {
	return prior, priorErr
}
