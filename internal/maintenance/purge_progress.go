package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const purgeProgressFormat = "tenetora-go-runtime-purge-progress-v1"

type purgeProgress struct {
	Format    string     `json:"format"`
	Home      string     `json:"home_sha256"`
	Directory string     `json:"directory_id"`
	Inventory string     `json:"inventory_sha256"`
	Completed int        `json:"completed"`
	Current   *purgeItem `json:"current,omitempty"`
}

func purgeIdentityEqual(left, right purgeItem) bool {
	if left.Path != right.Path || left.ID != right.ID || left.Directory != right.Directory ||
		left.SHA256 != right.SHA256 || left.Mode != right.Mode || (left.Stream == nil) != (right.Stream == nil) {
		return false
	}
	return left.Stream == nil || *left.Stream == *right.Stream
}

func selectPurgeProgress(ctx context.Context, store *safeio.Store, name string) (purgeProgress, []byte, *safeio.InputVersion, error) {
	var progress purgeProgress
	raw, input, err := store.SelectInput(ctx, name, strictjson.MaxBytes, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return progress, nil, nil, nil
	}
	if err != nil {
		return progress, nil, nil, err
	}
	if err := beforeUninstallControlWrite(ctx, store, name, input); err != nil {
		return progress, nil, nil, errors.Join(err, input.Close())
	}
	if err := strictjson.Decode(raw, &progress); err != nil {
		return progress, nil, nil, errors.Join(err, input.Close())
	}
	if progress.Format != purgeProgressFormat || !cleanupHex(progress.Home) || progress.Directory == "" ||
		!cleanupHex(progress.Inventory) || progress.Completed < 0 {
		return progress, nil, nil, errors.Join(safeio.ErrChanged, input.Close())
	}
	return progress, raw, input, nil
}

func writePurgeProgress(ctx context.Context, parent *safeio.Store, name string, next purgeProgress) (returned error) {
	if next.Format != purgeProgressFormat || !cleanupHex(next.Home) || !cleanupHex(next.Inventory) {
		return safeio.ErrChanged
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	_, old, selected, err := selectPurgeProgress(ctx, parent, name)
	if err != nil {
		return err
	}
	if selected == nil {
		err = parent.PublishModeContext(ctx, name, raw, 0600, uninstallPublicationAuthorizers(ctx, parent, name)...)
	} else {
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		err = parent.ReplaceInput(ctx, name, cleanupDigest(old), 0600, selected, raw, 0600, strictjson.MaxBytes, uninstallPublicationAuthorizers(ctx, parent, name)...)
	}
	if err != nil {
		return err
	}
	return parent.ConfirmFileDurable(ctx, name, cleanupDigest(raw), strictjson.MaxBytes)
}

func performPurgeInventory(ctx context.Context, store, parent *safeio.Store, name string, r purgeState) error {
	encoded, err := json.Marshal(r)
	if err != nil {
		return err
	}
	id := cleanupDigest(encoded)
	progress, _, input, err := selectPurgeProgress(ctx, parent, name)
	if input != nil {
		err = errors.Join(err, input.Close())
	}
	if err != nil {
		return err
	}
	if progress.Format == "" || progress.Directory != r.Directory {
		progress = purgeProgress{Format: purgeProgressFormat, Home: r.Home, Directory: r.Directory, Inventory: id}
	} else if progress.Home != r.Home || progress.Inventory != id || progress.Completed > len(r.Items) {
		return safeio.ErrChanged
	}
	if progress.Current != nil && (progress.Completed == len(r.Items) || !purgeIdentityEqual(*progress.Current, r.Items[progress.Completed])) {
		return safeio.ErrChanged
	}
	for index := progress.Completed; index < len(r.Items); index++ {
		item := r.Items[index]
		if progress.Current == nil {
			progress.Current = &item
		}
		// Use exactly the selected immutable row plus its latest mutable
		// native witness. A page-wide re-publication is never needed.
		selected := purgeState{Format: purgeFormat, Directory: r.Directory, Home: r.Home, Items: []purgeItem{*progress.Current}}
		if err := selected.validate(store.Path()); err != nil {
			return err
		}
		if err := retirePurgeItem(ctx, store, progress.Current, func() error {
			return writePurgeProgress(ctx, parent, name, progress)
		}); err != nil {
			return err
		}
		progress.Completed, progress.Current = index+1, nil
		if err := writePurgeProgress(ctx, parent, name, progress); err != nil {
			return err
		}
	}
	return nil
}
