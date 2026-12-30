//go:build !windows

package maintenance

import (
	"context"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func validateUninstallParentOrigin(_ *safeio.Store, record runtimeUninstall) error {
	if record.ParentOrigin != nil {
		return safeio.ErrChanged
	}
	return nil
}
func selectParentOriginRemoval(context.Context, *safeio.Store, *safeio.Store, uninstallJournal, *runtimeUninstall) (parentOriginRetirementLease, error) {
	return nil, nil
}
