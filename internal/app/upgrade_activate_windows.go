//go:build windows

package app

import (
	"context"
	"os"
	"strings"

	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installplan"
)

func activatePreparedWindowsUpgrade(ctx context.Context, options installplan.Options, authorization installmachine.UpgradeAuthorization, directory, manifest string) (installmachine.Result, error) {
	options.Environment = map[string]string{}
	for _, row := range os.Environ() {
		if key, value, ok := strings.Cut(row, "="); ok {
			options.Environment[key] = value
		}
	}
	return installmachine.ActivateWindowsUpgrade(ctx, options, authorization, directory, manifest)
}
