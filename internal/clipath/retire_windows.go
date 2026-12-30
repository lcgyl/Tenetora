//go:build windows

package clipath

import (
	"context"
	"errors"
	"io/fs"
	"path"
)

// retireProfilesPlatform settles only a PATH operation that was created by
// this exact native home and user home. The operation receipt contains the
// raw registry Before/After values and TxR restore performs the final CAS;
// this function never parses or edits PATH text directly.
func retireProfilesPlatform(ctx context.Context, o Options) ([]ProfileRetirement, error) {
	namespace := registryNamespace
	if o.namespace != "" {
		namespace = o.namespace
	}
	// The final restore acquires the writer lock itself. Keep this discovery
	// selection read-only so it cannot deadlock against restoreWindows.
	selection, err := selectWindows(ctx, o, false, namespace)
	if err != nil {
		return nil, err
	}
	defer selection.close()
	entries, err := selection.home.ReadDirBounded(ctx, stateBase, 1025)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || len(entries) > 1024 {
		return nil, errors.Join(ErrConflict, err)
	}
	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Name() == ".lock" {
			continue
		}
		if !entry.IsDir() || !windowsOperationID.MatchString(entry.Name()) {
			return nil, ErrConflict
		}
		ids = append(ids, entry.Name())
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) != 1 {
		return nil, ErrConflict
	}
	id := ids[0]
	v, w, err := selection.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := w.close(); err != nil {
		return nil, err
	}
	if !windowsPathHasValue(v.After, path.Join(o.Home, "bin")) {
		return nil, nil
	}
	if v.Phase == "restored" || v.Phase == "rolled-back" {
		return []ProfileRetirement{{Profile: `HKCU\Environment\Path`, Status: "removed"}}, nil
	}
	if o.DryRun {
		return []ProfileRetirement{{Profile: `HKCU\Environment\Path`, Status: "planned"}}, nil
	}
	result, err := restoreWindows(ctx, o, id, namespace)
	if err != nil {
		status := "recovery-required"
		if result.Status == "BLOCKED" {
			status = "blocked"
		}
		return []ProfileRetirement{{Profile: `HKCU\Environment\Path`, Status: status}}, err
	}
	if result.Status != "restored" && result.Status != "rolled-back" {
		return []ProfileRetirement{{Profile: `HKCU\Environment\Path`, Status: "recovery-required"}}, ErrRecovery
	}
	return []ProfileRetirement{{Profile: `HKCU\Environment\Path`, Status: "removed"}}, nil
}

func windowsPathHasValue(value registryValue, bin string) bool {
	text, err := value.text()
	return err == nil && windowsPathHas(text, bin)
}

func recoverFlatProfileRetirementsPlatform(ctx context.Context, o Options) ([]ProfileRetirement, error) {
	return nil, nil
}
