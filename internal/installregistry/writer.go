package installregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type storageDirectory struct {
	path    string
	version *safeio.MetadataVersion
	managed bool
}
type storageSelection struct {
	homes        Homes
	anchor       string
	store        *safeio.Store
	dirs         []storageDirectory
	lockVersion  *safeio.InputVersion
	lockMetadata *safeio.MetadataVersion
	heldLock     *safeio.NativeLock
}

func absent(err error) bool {
	return !safeio.HasGateCompletionFailure(err) && errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) && !errors.Is(err, safeio.ErrFixedPending) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// registryInputPublicationMode is only for inputs already authenticated by
// MetadataPrivateOwned. Windows display bits are not their private policy;
// the native DACL is verified separately and the publication mode is logical.
func registryInputPublicationMode(facts safeio.InputFacts) uint32 {
	if runtime.GOOS == "windows" {
		return 0600
	}
	return uint32(facts.Mode.Perm())
}

func selectStorage(ctx context.Context, h Homes) (*storageSelection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	home := h.RegistryHome
	anchor := home
	for {
		info, e := os.Lstat(anchor)
		if e == nil {
			if !info.IsDir() {
				return nil, errors.New("installation registry home ancestor is not a directory")
			}
			break
		}
		if !errors.Is(e, fs.ErrNotExist) {
			return nil, e
		}
		anchor = filepath.Dir(anchor)
	}
	return selectStorageAt(ctx, h, anchor)
}

// Recovery uses the original store root so publication paths and proofs retain
// their meaning after this operation has prepared a previously missing home.
func selectStorageAt(ctx context.Context, h Homes, anchor string) (*storageSelection, error) {
	home := h.RegistryHome
	rel, err := filepath.Rel(anchor, home)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || !filepath.IsAbs(anchor) {
		return nil, errors.New("registry storage anchor does not contain the selected home")
	}
	store, err := safeio.Open(anchor)
	if err != nil {
		return nil, err
	}
	if store.Path() != anchor {
		return nil, errors.Join(safeio.ErrChanged, store.Close())
	}
	s := &storageSelection{homes: h, anchor: anchor, store: store}
	paths := []string{anchor}
	current := anchor
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			current = filepath.Join(current, part)
			paths = append(paths, current)
		}
	}
	paths = append(paths, filepath.Join(home, "state"), filepath.Join(home, "state/go-v1"))
	for _, path := range paths {
		d := storageDirectory{path: path, managed: path == home || strings.HasPrefix(path, home+string(filepath.Separator))}
		d.version, err = s.selectDirectory(ctx, d)
		if absent(err) {
			err = nil
		} // No version exists until explicit preparation succeeds.
		if err != nil {
			s.close()
			return nil, err
		}
		s.dirs = append(s.dirs, d)
	}
	if err = s.check(ctx); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}
func (s *storageSelection) relative(path string) string {
	rel, _ := filepath.Rel(s.anchor, path)
	return filepath.ToSlash(rel)
}
func (s *storageSelection) target() string {
	return s.relative(filepath.Join(s.homes.RegistryHome, filepath.FromSlash(RegistryPath)))
}
func (s *storageSelection) lockPath() string {
	return s.relative(filepath.Join(s.homes.RegistryHome, filepath.FromSlash(LockPath)))
}
func (s *storageSelection) selectDirectory(ctx context.Context, d storageDirectory) (*safeio.MetadataVersion, error) {
	purpose := safeio.MetadataObserve
	if d.managed {
		purpose = safeio.MetadataPrivateOwned
	}
	version, err := s.store.SelectDirectoryMetadata(ctx, s.relative(d.path), purpose)
	if err != nil {
		return nil, err
	}
	facts, err := version.Facts()
	if err != nil || facts.Kind != "directory" || d.managed && !facts.OwnerVerified {
		version.Close()
		return nil, errors.Join(err, errors.New("installation registry storage directory is not private or changed kind"))
	}
	return version, nil
}
func (s *storageSelection) close() {
	if s.lockVersion != nil {
		s.lockVersion.Close()
	}
	if s.lockMetadata != nil {
		s.lockMetadata.Close()
	}
	for _, d := range s.dirs {
		if d.version != nil {
			d.version.Close()
		}
	}
	if s.store != nil {
		s.store.Close()
	}
}
func (s *storageSelection) checkMetadata(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, d := range s.dirs {
		if d.version == nil {
			continue
		}
		named, err := NormalizePath(d.path, s.homes.UserHome)
		if err != nil || named != d.path {
			return safeio.ErrChanged
		}
		if err := d.version.CheckDirectory(ctx, s.store, s.relative(d.path)); err != nil {
			return err
		}
	}
	if s.lockMetadata != nil {
		if err := s.lockMetadata.Check(ctx, s.store, s.lockPath()); err != nil {
			return err
		}
	}
	return nil
}

func (s *storageSelection) check(ctx context.Context) error {
	if err := s.checkMetadata(ctx); err != nil {
		return err
	}
	if s.lockVersion != nil {
		if s.heldLock != nil {
			return s.heldLock.CheckInput(ctx, s.lockVersion)
		}
		if runtime.GOOS == "windows" {
			// Another handle may own the kernel byte range while this original
			// selection waits. Metadata still authenticates its native object,
			// private DACL and parent edges; full byte verification runs through
			// the acquiring NativeLock before any registry mutation is allowed.
			if s.lockMetadata == nil {
				return safeio.ErrChanged
			}
			return nil // Original metadata was checked above; bytes require the owner.
		}
		return s.lockVersion.Check(ctx, s.store, s.lockPath())
	}
	return nil
}

// captureLockInput binds the original byte selection and its independently
// retained native metadata to the same object. The metadata owner survives
// until storage closes; it cannot be reconstructed from Before JSON.
func (s *storageSelection) captureLockInput(ctx context.Context) error {
	if s.lockVersion != nil || s.lockMetadata != nil {
		return safeio.ErrChanged
	}
	meta, err := s.store.SelectMetadata(ctx, s.lockPath(), safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	_, version, err := s.store.SelectInputFromMetadata(ctx, s.lockPath(), 1024, meta)
	if err != nil {
		return errors.Join(err, meta.Close())
	}
	s.lockMetadata, s.lockVersion = meta, version
	return nil
}
func (s *storageSelection) prepare(ctx context.Context) error {
	for i := range s.dirs {
		d := &s.dirs[i]
		if d.version == nil {
			if err := s.check(ctx); err != nil {
				return err
			}
			if err := s.store.EnsureDirectory(ctx, s.relative(d.path)); err != nil {
				return err
			}
			var err error
			d.version, err = s.selectDirectory(ctx, *d)
			if err != nil {
				return err
			}
		}
	}
	return s.check(ctx)
}
func (s *storageSelection) lock(ctx context.Context) (func() error, error) {
	path := s.lockPath()
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	if _, err := s.store.EntryKind(path); absent(err) {
		var proof safeio.PublicationProof
		err = s.store.PublishModeContext(ctx, path, nil, 0600, func(p safeio.PublicationProof) error { proof = p; return s.check(ctx) })
		if proof.Format != "" {
			if cleanupErr := s.store.CleanupPublication(context.Background(), proof); cleanupErr != nil {
				return nil, errors.Join(err, cleanupErr)
			}
		}
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	held, err := s.store.LockExistingNative(ctx, path)
	if err != nil {
		return nil, err
	}
	_, version, err := held.SelectInput(ctx, 1024)
	if err != nil {
		return nil, errors.Join(err, held.Close())
	}
	s.lockVersion = version
	s.heldLock = held
	if err = s.check(ctx); err != nil {
		err = errors.Join(err, held.Close())
		s.heldLock = nil
		version.Close()
		s.lockVersion = nil
		return nil, err
	}
	return held.Close, nil
}

func mutate(ctx context.Context, options Options, now time.Time, apply func(*Document) ([]string, bool, error)) (Mutation, error) {
	return mutateAfterPublication(ctx, options, now, apply, nil)
}
func mutateAfterPublication(ctx context.Context, options Options, now time.Time, apply func(*Document) ([]string, bool, error), afterPublication func() error, beforeInitialRead ...func()) (result Mutation, returned error) {
	result = Mutation{Status: "error", Selected: []string{}}
	if len(beforeInitialRead) > 1 {
		return result, errors.New("at most one private initial-read boundary is supported")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if now.IsZero() {
		return result, errors.New("an explicit registry mutation clock is required")
	}
	h, err := normalizedHomes(options.Homes)
	if err != nil {
		return result, err
	}
	s, err := selectStorage(ctx, h)
	if err != nil {
		return result, err
	}
	defer s.close()
	var release func() error
	defer func() {
		if release == nil {
			return
		}
		if err := release(); err != nil {
			if returned == nil {
				if result.OperationCommitted {
					result.Status = "committed-lock-release-unconfirmed"
				} else {
					result.Status = "lock-release-unconfirmed"
				}
			}
			returned = errors.Join(returned, err)
		}
	}()
	// Observe absence before producer discovery, without selecting business
	// bytes. A concurrently initialized registry must not become an unlocked
	// advisory snapshot while another legitimate producer is publishing it.
	_, entryErr := s.store.EntryKind(s.target())
	if safeio.HasGateCompletionFailure(entryErr) {
		return result, entryErr
	}
	missing := absent(entryErr)
	if entryErr != nil && !missing && !errors.Is(entryErr, safeio.ErrFixedPending) {
		return result, entryErr
	}
	if _, lockErr := s.store.EntryKind(s.lockPath()); lockErr == nil {
		// An existing producer implies its ancestors already exist. prepare
		// only admits their actual private selections; it does not rewrite them.
		if err := s.prepare(ctx); err != nil {
			return result, err
		}
		release, err = s.lock(ctx)
		if err != nil {
			return result, err
		}
	} else if !absent(lockErr) {
		return result, lockErr
	}
	var initial *registryInput
	if release == nil && missing {
		// A no-op on a proven absent registry stays entirely read-only. A
		// mutation uses this only for semantic validation, then takes its actual
		// Before once under exclusion; no existing object's snapshot is replaced.
		initial = &registryInput{snapshot: empty(h)}
		err = nil
	} else {
		if len(beforeInitialRead) == 1 {
			beforeInitialRead[0]()
		}
		initial, err = readInput(ctx, s)
	}
	if initial != nil {
		initial.close()
	}
	if safeio.HasGateCompletionFailure(err) {
		return result, err
	}
	pending := errors.Is(err, safeio.ErrFixedPending)
	if err != nil && !pending {
		return result, err
	}
	if !pending {
		result.Snapshot = initial.snapshot
		if options.ExpectedRevision != nil && *options.ExpectedRevision != initial.snapshot.Document.Revision {
			return result, errors.New("registry revision changed; reload the selected entries")
		}
		// Only an explicitly pending fixed transaction may defer this preflight
		// until recovery under the domain lock. Other invalid input stays read-only.
		preview := cloneDocument(initial.snapshot.Document)
		_, changed, err := apply(&preview)
		if err != nil {
			return result, err
		}
		if !changed {
			result.Status = "unchanged"
			return result, nil
		}
		if err := validateOutput(&preview, h, now); err != nil {
			return result, err
		}
	}
	if release == nil {
		if err := s.prepare(ctx); err != nil {
			return result, err
		}
		release, err = s.lock(ctx)
		if err != nil {
			return result, err
		}
	}
	if recovery, recoverErr := s.store.RecoverFixed(ctx, s.target()); recoverErr != nil {
		if recovery.RecoveryRequired {
			result.Status = "recovery-required"
		}
		return result, recoverErr
	}
	current, err := readInput(ctx, s)
	if current != nil {
		defer current.close()
	}
	if err != nil {
		return result, err
	}
	result.Snapshot = current.snapshot
	if options.ExpectedRevision != nil && *options.ExpectedRevision != current.snapshot.Document.Revision {
		return result, errors.New("registry revision changed; reload the selected entries")
	}
	doc := cloneDocument(current.snapshot.Document)
	selected, changed, err := apply(&doc)
	if err != nil {
		return result, err
	}
	result.Selected = selected
	if options.BeforeCommit != nil {
		if err := options.BeforeCommit(ctx); err != nil {
			return result, err
		}
	}
	if err := s.check(ctx); err != nil {
		return result, err
	}
	if !changed {
		result.Status = "unchanged"
		return result, nil
	}
	if err := validateOutput(&doc, h, now); err != nil {
		return result, err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return result, err
	}
	raw = append(raw, '\n')
	var proof safeio.PublicationProof
	capture := func(value safeio.PublicationProof) error { proof = value; return s.check(ctx) }
	if current.snapshot.Present {
		facts, factsErr := current.version.Facts()
		if factsErr != nil {
			return result, factsErr
		}
		// Windows reports a plain Lstat 0666 for a private 0600 file; the
		// publication contract's logical mode stays authoritative there.
		expected, target := facts.Mode.Perm(), facts.Mode.Perm()
		if runtime.GOOS == "windows" {
			expected, target = 0600, 0600
		}
		err = s.store.ReplaceInput(ctx, s.target(), hash(current.raw), expected, current.version, raw, target, MaxBytes, capture)
	} else {
		err = s.store.PublishModeContext(ctx, s.target(), raw, 0600, capture)
	}
	fixed, fixedError := safeio.FixedOutcomeFromError(err)
	if err == nil || fixedError && fixed.Committed || !fixedError && proof.Format != "" && s.store.CheckPublication(context.Background(), proof) == nil {
		result.OperationCommitted = true
	}
	if !result.OperationCommitted {
		result.Status = "publication-unconfirmed"
		if err == nil {
			err = errors.New("installation registry publication could not be confirmed")
		}
		return result, err
	}
	result.Changed = true
	result.Status = "updated"
	result.Snapshot = Snapshot{RegistryPath: empty(h).RegistryPath, Present: true, Document: doc}
	if err != nil {
		result.Status = "committed-durability-unconfirmed"
	}
	if afterPublication != nil {
		if followupErr := afterPublication(); followupErr != nil {
			result.Status = "committed-followup-unconfirmed"
			err = errors.Join(err, followupErr)
		}
	}
	// Bind a final opened output to the original publication proof. Keep its
	// inode pinned through anchor cleanup, then check bytes/mode/name once more.
	output, e := s.publicationInput(context.Background(), proof)
	if e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	defer output.Close()
	check := func() error {
		if e := s.check(context.Background()); e != nil {
			return e
		}
		bytes, e := s.store.ReadInput(context.Background(), s.target(), MaxBytes, output)
		if e != nil || !bytesEqual(bytes, raw) {
			return safeio.ErrChanged
		}
		return nil
	}
	if e = s.store.CheckPublication(context.Background(), proof); e == nil {
		e = check()
	}
	if e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	if e = s.store.CleanupPublication(context.Background(), proof); e != nil {
		result.Status = "committed-cleanup-unconfirmed"
		err = errors.Join(err, e)
	}
	if e = check(); e != nil {
		result.Status = "committed-output-changed"
		err = errors.Join(err, e)
	}
	if ctx.Err() != nil {
		result.Status = "committed-cancelled"
		err = errors.Join(err, ctx.Err())
	}
	return result, err
}
func bytesEqual(a, b []byte) bool { return bytes.Equal(a, b) }
func cloneSurfaces(value map[string][]string) map[string][]string {
	result := map[string][]string{}
	for key, v := range value {
		result[key] = append([]string{}, v...)
	}
	return result
}
func cloneDocument(doc Document) Document {
	doc.Global.Surfaces = cloneSurfaces(doc.Global.Surfaces)
	doc.Global.IgnoredTools = append([]string{}, doc.Global.IgnoredTools...)
	doc.Projects = append([]ProjectEntry{}, doc.Projects...)
	for i := range doc.Projects {
		doc.Projects[i].Surfaces = cloneSurfaces(doc.Projects[i].Surfaces)
		if doc.Projects[i].Governance != nil {
			gov := *doc.Projects[i].Governance
			doc.Projects[i].Governance = &gov
		}
	}
	return doc
}
func validateOutput(doc *Document, h Homes, now time.Time) error {
	if doc.Revision == math.MaxUint64 {
		return errors.New("installation registry revision exceeds its bound")
	}
	doc.Revision++
	doc.UpdatedAt = now.UTC().Format(time.RFC3339)
	if doc.Global.LastSeenAt == "" {
		doc.Global.LastSeenAt = doc.UpdatedAt
	}
	slices.SortFunc(doc.Projects, func(a, b ProjectEntry) int { return strings.Compare(a.Path, b.Path) })
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil || len(raw)+1 > MaxBytes {
		return errors.New("installation registry exceeds its byte budget")
	}
	_, err = decode(raw, h)
	return err
}

func RegisterProject(ctx context.Context, options Options, value ProjectRegistration, now time.Time) (Mutation, error) {
	return RegisterProjects(ctx, options, []ProjectRegistration{value}, now)
}
func RegisterProjects(ctx context.Context, options Options, values []ProjectRegistration, now time.Time) (Mutation, error) {
	if len(values) > MaxProjects {
		return Mutation{Status: "error"}, errors.New("registration request exceeds project bound")
	}
	h, err := normalizedHomes(options.Homes)
	if err != nil {
		return Mutation{Status: "error"}, err
	}
	prepared := []ProjectRegistration{}
	seen := map[string]bool{}
	for _, value := range values {
		value, err = normalizeProject(value, h)
		if err != nil {
			return Mutation{Status: "error"}, err
		}
		if seen[value.Path] {
			return Mutation{Status: "error"}, errors.New("duplicate project in registration request")
		}
		seen[value.Path] = true
		if len(value.Surfaces) > 0 || value.Governance != nil {
			prepared = append(prepared, value)
		}
	}
	return mutate(ctx, options, now, func(doc *Document) ([]string, bool, error) {
		selected := []string{}
		for _, value := range prepared {
			index := slices.IndexFunc(doc.Projects, func(entry ProjectEntry) bool { return entry.Path == value.Path })
			entry := ProjectEntry{Path: value.Path, ProjectID: projectID(value.Path), Surfaces: cloneSurfaces(value.Surfaces), Governance: value.Governance, LastSeenAt: now.UTC().Format(time.RFC3339)}
			if index >= 0 {
				previous := doc.Projects[index]
				if len(entry.Surfaces) == 0 {
					entry.Surfaces = cloneSurfaces(previous.Surfaces)
				}
				if entry.Governance == nil {
					entry.Governance = previous.Governance
				}
				doc.Projects[index] = entry
			} else {
				doc.Projects = append(doc.Projects, entry)
			}
			selected = append(selected, value.Path)
		}
		if len(doc.Projects) > MaxProjects {
			return nil, false, errors.New("installation registry exceeds project bound")
		}
		slices.Sort(selected)
		return selected, len(prepared) > 0, nil
	})
}
func Prune(ctx context.Context, options Options, paths []string, now time.Time) (Mutation, error) {
	h, err := normalizedHomes(options.Homes)
	if err != nil {
		return Mutation{Status: "error"}, err
	}
	selected := []string{}
	for _, raw := range paths {
		path, err := CanonicalProjectPath(raw, h)
		if err != nil {
			return Mutation{Status: "error"}, err
		}
		selected = append(selected, path)
	}
	slices.Sort(selected)
	selected = slices.Compact(selected)
	return mutate(ctx, options, now, func(doc *Document) ([]string, bool, error) {
		removed := []string{}
		remaining := []ProjectEntry{}
		for _, entry := range doc.Projects {
			if slices.Contains(selected, entry.Path) {
				removed = append(removed, entry.Path)
			} else {
				remaining = append(remaining, entry)
			}
		}
		doc.Projects = remaining
		return removed, len(removed) > 0, nil
	})
}
func RegisterGlobals(ctx context.Context, options Options, raw []string, now time.Time) (Mutation, error) {
	return mutateGlobals(ctx, options, raw, now, false)
}
func ForgetGlobals(ctx context.Context, options Options, raw []string, now time.Time) (Mutation, error) {
	return mutateGlobals(ctx, options, raw, now, true)
}

// ForgetProjectSurface removes one verified detached tool from a project.
// Governance and all other installation surfaces retain their original data.
func ForgetProjectSurface(ctx context.Context, options Options, root, tool string, now time.Time) (Mutation, error) {
	project, err := CanonicalProjectPath(root, options.Homes)
	if err != nil {
		return Mutation{Status: "error"}, err
	}
	if _, err := tools([]string{tool}); err != nil {
		return Mutation{Status: "error"}, err
	}
	return mutate(ctx, options, now, func(doc *Document) ([]string, bool, error) {
		for index := range doc.Projects {
			entry := &doc.Projects[index]
			if entry.Path == project {
				if _, exists := entry.Surfaces[tool]; exists {
					delete(entry.Surfaces, tool)
					if len(entry.Surfaces) == 0 && entry.Governance == nil {
						doc.Projects = slices.Delete(doc.Projects, index, index+1)
					}
					return []string{project}, true, nil
				}
				break
			}
		}
		return nil, false, nil
	})
}
func mutateGlobals(ctx context.Context, options Options, raw []string, now time.Time, forget bool) (Mutation, error) {
	selected, err := tools(raw)
	if err != nil {
		return Mutation{Status: "error"}, err
	}
	return mutate(ctx, options, now, func(doc *Document) ([]string, bool, error) {
		for _, tool := range selected {
			if forget {
				delete(doc.Global.Surfaces, tool)
				if !slices.Contains(doc.Global.IgnoredTools, tool) {
					doc.Global.IgnoredTools = append(doc.Global.IgnoredTools, tool)
				}
			} else {
				doc.Global.Surfaces[tool] = []string{"global"}
				doc.Global.IgnoredTools = slices.DeleteFunc(doc.Global.IgnoredTools, func(value string) bool { return value == tool })
			}
		}
		if len(selected) > 0 {
			doc.Global.LastSeenAt = now.UTC().Format(time.RFC3339)
		}
		slices.Sort(doc.Global.IgnoredTools)
		return selected, len(selected) > 0, nil
	})
}

func (s *storageSelection) publicationInput(ctx context.Context, proof safeio.PublicationProof) (*safeio.InputVersion, error) {
	if err := s.store.CheckPublication(ctx, proof); err != nil {
		return nil, err
	}
	path := s.target()
	meta, err := s.store.SelectMetadata(ctx, path, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	if err != nil || facts.NativeID != proof.FileID || runtime.GOOS != "windows" && uint32(facts.Mode.Perm()) != proof.Mode {
		return nil, safeio.ErrChanged
	}
	if err := s.store.CheckPublication(ctx, proof); err != nil {
		return nil, err
	}
	_, version, err := s.store.SelectInputFromMetadata(ctx, path, MaxBytes, meta)
	if err != nil {
		return nil, err
	}
	if err := s.store.CheckPublication(ctx, proof); err != nil {
		version.Close()
		return nil, err
	}
	return version, nil
}

// The ordinary registry historically allows current-owner 0640/0644 data.
// Use its explicit native owned profile, not the stricter state600 purpose.
func (s *storageSelection) selectOwnedInput(ctx context.Context, path string, limit int64) ([]byte, *safeio.InputVersion, error) {
	meta, err := s.store.SelectMetadata(ctx, path, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, nil, err
	}
	defer meta.Close()
	return s.store.SelectInputFromMetadata(ctx, path, limit, meta)
}
