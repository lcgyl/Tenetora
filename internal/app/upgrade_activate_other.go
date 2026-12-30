//go:build !windows

package app

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installplan"
)

func activatePreparedWindowsUpgrade(context.Context, installplan.Options, installmachine.UpgradeAuthorization, string, string) (installmachine.Result, error) {
	return installmachine.Result{}, errors.New("unexpected detached native activation")
}
