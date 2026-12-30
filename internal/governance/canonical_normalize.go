package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
)

func legacySkillPath(relative string) bool {
	return validReference(relative) && path.Dir(relative) == Canonical+"/skills" && strings.HasPrefix(path.Base(relative), "agent-harness") && strings.HasSuffix(relative, ".md")
}
func canonicalSkillTarget(relative string) string {
	if !legacySkillPath(relative) {
		return ""
	}
	return Canonical + "/skills/" + strings.Replace(path.Base(relative), "agent-harness", "tenetora", 1)
}

type canonicalMigrationSnapshot struct {
	Entries []treeEntry
	Files   []legacyFile
}

func nativeMigrationInternal(relative string) bool {
	if relative == stateformat.Directory || strings.HasPrefix(relative, stateformat.Directory+"/") {
		return true
	}
	if path.Dir(relative) == Canonical+"/state" {
		switch path.Base(relative) {
		case "commit-hooks.json", "commit-hooks-operation.json", ".commit-hooks.lock":
			return true
		}
		if strings.HasPrefix(path.Base(relative), "commit-hooks-legacy-") && strings.HasSuffix(relative, ".json") {
			return true
		}
	}
	for _, part := range strings.Split(relative, "/") {
		if strings.HasPrefix(part, ".tenetora-init-pub-") || strings.HasPrefix(part, ".tenetora-write-") || strings.HasPrefix(part, ".tenetora-remove-") {
			return true
		}
	}
	return false
}
func canonicalMigrationSnapshotAt(ctx context.Context, store *safeio.Store) (canonicalMigrationSnapshot, error) {
	result := canonicalMigrationSnapshot{Entries: []treeEntry{}, Files: []legacyFile{}}
	entries, err := inspectTree(ctx, store, Canonical, true)
	if err != nil {
		return result, err
	}
	total := 0
	for _, entry := range entries {
		if nativeMigrationInternal(entry.Path) {
			continue
		}
		result.Entries = append(result.Entries, entry)
		if entry.Mode.IsDir() {
			continue
		}
		relative := strings.TrimPrefix(entry.Path, Canonical+"/")
		if preserveLegacySemantics(relative) && relative != "state/current-alignment.json" && relative != "manifest.json" {
			continue
		}
		if !slices.Contains([]string{"", ".json", ".md", ".mdc", ".py", ".sh", ".toml", ".txt", ".yaml", ".yml"}, strings.ToLower(legacyTextExtension(relative))) {
			continue
		}
		raw, err := store.ReadFile(entry.Path, maxInitFileBytes)
		if err != nil {
			return result, err
		}
		total += len(raw)
		if total > 32*1024*1024 {
			return result, errors.New("canonical normalization inputs exceed byte bound")
		}
		result.Files = append(result.Files, legacyFile{Path: relative, Raw: raw, Mode: entry.Mode.Perm()})
	}
	authoredState := slices.ContainsFunc(result.Entries, func(entry treeEntry) bool {
		return strings.HasPrefix(entry.Path, Canonical+"/state/")
	})
	if !authoredState {
		result.Entries = slices.DeleteFunc(result.Entries, func(entry treeEntry) bool { return entry.Path == Canonical+"/state" })
	}
	return result, ctx.Err()
}
func canonicalNormalizationWrites(snapshot canonicalMigrationSnapshot, now time.Time) ([]initWrite, error) {
	writes := []initWrite{}
	existing := map[string]bool{}
	for _, entry := range snapshot.Entries {
		existing[entry.Path] = true
	}
	for _, file := range snapshot.Files {
		relative := Canonical + "/" + file.Path
		after := rewrittenLegacyFile(file)
		if legacySkillPath(relative) && !existing[canonicalSkillTarget(relative)] {
			writes = append(writes, initWrite{
				Path: canonicalSkillTarget(relative), After: after, AfterMode: legacyCopyMode(file.Mode), legacySkillSource: relative,
			}, initWrite{
				Path: relative, Before: file.Raw, After: file.Raw, BeforePresent: true,
				BeforeMode: file.Mode, AfterMode: file.Mode, Delete: true, LegacySkillMove: true,
			})
			continue
		}
		if !bytes.Equal(after, file.Raw) {
			writes = append(writes, initWrite{Path: relative, Before: file.Raw, After: after, BeforePresent: true, BeforeMode: file.Mode, AfterMode: file.Mode})
		}
	}
	if len(writes) > 0 {
		for _, file := range snapshot.Files {
			if file.Path != "manifest.json" {
				continue
			}
			var manifest map[string]json.RawMessage
			if err := json.Unmarshal(file.Raw, &manifest); err != nil {
				return nil, err
			}
			manifest["semantic_review_status"], _ = json.Marshal("required")
			manifest["updated_at"], _ = json.Marshal(now.UTC().Format(time.RFC3339))
			after := jsonDocument(manifest)
			writes = append(writes, initWrite{Path: Canonical + "/manifest.json", Before: file.Raw, After: after, BeforePresent: true, BeforeMode: file.Mode, AfterMode: file.Mode})
			break
		}
	}
	slices.SortStableFunc(writes, func(a, b initWrite) int {
		if a.Path == Canonical+"/manifest.json" {
			return 1
		}
		if b.Path == Canonical+"/manifest.json" {
			return -1
		}
		if a.Delete != b.Delete {
			if a.Delete {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Path, b.Path)
	})
	total := 0
	for _, write := range writes {
		total += len(write.Before)
		if !write.Delete {
			total += len(write.After)
		}
	}
	if len(writes) > 512 || total > 32*1024*1024 {
		return nil, errors.New("canonical normalization write set exceeds native transaction bound")
	}
	return writes, nil
}

func normalizeCanonicalMigration(ctx context.Context, store *safeio.Store, result MigrationResult, now time.Time, bindingCheck func() error, beforeFile func(int) error, afterPlan ...func() error) (MigrationResult, error) {
	if bindingCheck != nil {
		if err := bindingCheck(); err != nil {
			return result, err
		}
	}
	initial, err := canonicalMigrationSnapshotAt(ctx, store)
	if err != nil {
		return result, err
	}
	writes, err := canonicalNormalizationWrites(initial, now)
	if err != nil {
		return result, err
	}
	if len(writes) == 0 {
		if !result.Applied {
			result.Status = "current"
		}
		return result, nil
	}
	rootInfo, err := os.Stat(store.Path())
	if err != nil {
		return result, err
	}
	canonical, err := store.OpenDirectory(Canonical)
	if err != nil {
		return result, err
	}
	defer canonical.Close()
	canonicalInfo, err := canonical.Stat(".")
	if err != nil {
		return result, err
	}
	if err := ensureInitPrivacy(ctx, store); err != nil {
		return result, err
	}
	unlock, err := store.Lock(ctx, initTransactions+"/.init.lock")
	if err != nil {
		return result, err
	}
	defer unlock()
	if err := recoverPendingInit(ctx, store); err != nil {
		return result, err
	}
	if _, err := recoverLegacyRetirement(ctx, store, nil); err != nil {
		return result, err
	}
	snapshot, err := canonicalMigrationSnapshotAt(ctx, store)
	if err != nil {
		return result, err
	}
	writes, err = canonicalNormalizationWrites(snapshot, now)
	if err != nil {
		return result, err
	}
	if len(writes) == 0 {
		result.Status = "current"
		return result, nil
	}
	outerIgnore, err := migrationOuterIgnoreInputs(store)
	if err != nil {
		return result, err
	}
	var privacyIndex source.LifecyclePrivacyIndex
	if err := preserveMigratedSkillPrivacy(ctx, store, &writes, nil, &privacyIndex); err != nil {
		return result, err
	}
	id, err := initIdentifier()
	if err != nil {
		return result, err
	}
	result.TransactionID = id
	result.RewriteReport = []MigrationRewrite{}
	for _, file := range snapshot.Files {
		if err := appendMigrationRewrite(&result.RewriteReport, file); err != nil {
			return result, err
		}
	}
	for n := range writes {
		if writes[n].Path == Canonical+"/manifest.json" {
			writes[n].MigrationReport = result.RewriteReport
		}
	}
	fence := func(own map[string]string) error {
		if bindingCheck != nil {
			if err := bindingCheck(); err != nil {
				return err
			}
		}
		if err := checkMigrationWriteVersions(ctx, store, writes, own); err != nil {
			return err
		}
		if err := source.ValidateLifecyclePrivacyIndex(ctx, store.Path(), privacyIndex); err != nil {
			return err
		}
		if err := checkMigrationOuterIgnoreInputs(store, outerIgnore); err != nil {
			return err
		}
		for _, write := range writes {
			if write.LegacySkillMove && write.BeforePublication != nil {
				raw, mode, exists, err := readInitVersion(store, write.BeforePublication.Anchor)
				if err != nil || !exists || !bytes.Equal(raw, write.Before) || mode != write.BeforeMode {
					return errors.New("retained original skill version changed during normalization")
				}
				if err := store.CheckPublicationFile(ctx, *write.BeforePublication, write.BeforePublication.Anchor); err != nil {
					return errors.New("retained original skill changed during normalization")
				}
			}
		}
		liveRoot, err := os.Stat(store.Path())
		if err != nil || !os.SameFile(rootInfo, liveRoot) {
			return errors.New("normalization project root changed")
		}
		live, err := store.OpenDirectory(Canonical)
		if err != nil {
			return err
		}
		actualInfo, err := live.Stat(".")
		live.Close()
		if err != nil || !os.SameFile(canonicalInfo, actualInfo) {
			return errors.New("canonical root identity changed during normalization")
		}
		after, err := canonicalMigrationSnapshotAt(ctx, store)
		if err != nil {
			return err
		}
		beforeEntries, afterEntries := []treeEntry{}, []treeEntry{}
		for _, entry := range snapshot.Entries {
			if _, changed := own[entry.Path]; !changed {
				beforeEntries = append(beforeEntries, entry)
			}
		}
		for _, entry := range after.Entries {
			if _, changed := own[entry.Path]; !changed {
				afterEntries = append(afterEntries, entry)
			}
		}
		if !slices.Equal(beforeEntries, afterEntries) {
			return errors.New("canonical normalization inventory changed")
		}
		for _, file := range snapshot.Files {
			relative := Canonical + "/" + file.Path
			raw, mode, exists, err := readInitVersion(store, relative)
			expected := digest(file.Raw)
			expectedMode := file.Mode
			if sha, changed := own[relative]; changed {
				if sha == "" {
					if exists || err != nil {
						return errors.New("retired canonical skill reappeared")
					}
					continue
				}
				expected = sha
				for _, write := range writes {
					if write.Path == relative {
						expectedMode = write.AfterMode
					}
				}
			}
			if err != nil || !exists || digest(raw) != expected || mode != expectedMode {
				return errors.New("canonical normalization input changed")
			}
		}
		return source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory)
	}
	if err := fence(map[string]string{}); err != nil {
		return result, err
	}
	for _, hook := range afterPlan {
		if err := hook(); err != nil {
			return result, err
		}
	}
	for n := range writes {
		write := &writes[n]
		if !write.LegacySkillMove {
			continue
		}
		raw, selected, err := store.SelectInput(ctx, write.Path, maxInitFileBytes, safeio.InputAuthored)
		if err != nil {
			return result, err
		}
		if !bytes.Equal(raw, write.Before) {
			return result, errors.Join(safeio.ErrChanged, selected.Close())
		}
		proof, err := store.AnchorInput(ctx, write.Path, digest(write.Before), write.BeforeMode, selected)
		if err := errors.Join(err, selected.Close()); err != nil {
			return result, err
		}
		if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), []string{proof.Anchor, proof.Temporary}); err != nil {
			return result, err
		}
		write.BeforePublication = &proof
	}
	state, err := applyInitWrites(ctx, store, id, writes, fence, beforeFile)
	if err != nil {
		result.Status = state
		result.Applied = state == "applied-private-cleanup-required"
		return result, err
	}
	result.Status = "repaired"
	result.Applied = true
	for _, write := range writes {
		if write.Path != Canonical+"/manifest.json" {
			result.Changed = append(result.Changed, strings.TrimPrefix(write.Path, Canonical+"/"))
		}
	}
	return result, nil
}
