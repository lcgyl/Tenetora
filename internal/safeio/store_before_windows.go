package safeio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"io"
	"io/fs"
	"os"
	"path"
)

type WindowsStoreBeforeFile struct {
	Present bool                  `json:"present"`
	Value   WindowsStoreFinalFile `json:"value"`
}
type WindowsStoreBeforeDirectory struct {
	Path     string `json:"path"`
	ID       string `json:"id"`
	Security string `json:"security"`
}
type WindowsStoreBeforePublication struct {
	Format           string                         `json:"format"`
	Home             string                         `json:"home"`
	Directories      [4]WindowsStoreBeforeDirectory `json:"directories"`
	Files            [5]WindowsStoreBeforeFile      `json:"files"`
	LockID           string                         `json:"lock_id"`
	LockSecurity     string                         `json:"lock_security"`
	ReleaseCount     int                            `json:"release_count"`
	Releases         [64]string                     `json:"releases"`
	ReleaseInventory string                         `json:"release_inventory"`
	Prepared         WindowsStoreBeforeFile         `json:"prepared"`
}

func (p *WindowsStoreBeforePublication) UnmarshalJSON(raw []byte) error {
	var fields struct {
		Format, Home, LockID, LockSecurity string
		Directories                        []json.RawMessage
		Files                              []json.RawMessage
	}
	// Typed decoding below enforces exact field names; this pass checks counts.
	var counts map[string]json.RawMessage
	if err := json.Unmarshal(raw, &counts); err != nil {
		return err
	}
	if err := json.Unmarshal(counts["directories"], &fields.Directories); err != nil {
		return err
	}
	if err := json.Unmarshal(counts["files"], &fields.Files); err != nil {
		return err
	}
	if len(fields.Directories) != 4 || len(fields.Files) != 5 {
		return ErrChanged
	}
	type plain WindowsStoreBeforePublication
	var value plain
	if err := strictjson.DecodeBounded(raw, &value, 32768); err != nil {
		return err
	}
	if value.Format == "tenetora-windows-copy-before-v2" || value.Format == "tenetora-windows-copy-before-v3" {
		var refs []string
		if err := json.Unmarshal(counts["releases"], &refs); err != nil {
			return err
		}
		if len(refs) != 64 || !validWindowsBeforeReleaseSet(value.Releases, value.ReleaseCount) || !windowsStoreDigest.MatchString(value.ReleaseInventory) {
			return ErrChanged
		}
	}
	if value.Format == "tenetora-windows-copy-before-v3" {
		if _, present := counts["prepared"]; !present {
			return ErrChanged
		}
		if value.Prepared.Value.Path != PrivateRuntimePreparedPath || value.Prepared.Value.ParentID != value.Directories[0].ID || value.Prepared.Value.ParentSecurity != value.Directories[0].Security {
			return ErrChanged
		}
	}
	*p = WindowsStoreBeforePublication(value)
	return nil
}

// BeforePublication describes only the same retained original Before bound to
// this actual lock-owning controller. It does not create or reselect Before.
func (c *WindowsReleaseStoreController) BeforePublication(ctx context.Context) (p WindowsStoreBeforePublication, returned error) {
	if err := c.BindBefore(ctx, c.before); err != nil {
		return p, err
	}
	facts, err := c.lock.Facts()
	if err != nil {
		return p, err
	}
	p, err = c.store.collectWindowsStoreBefore(ctx, c.before, c.session)
	if err != nil {
		return p, err
	}
	if p.LockID != facts.NativeID {
		return p, ErrChanged
	}
	return p, errors.Join(c.BindBefore(ctx, c.before), c.lock.Check(ctx))
}

// Collect only from this Store's retained original Before and active session.
// The caller either owns the real native lock or compares an issued snapshot.
func (s *Store) collectWindowsStoreBefore(ctx context.Context, before *WindowsReleaseStorePrevious, session *windowsStoreSession) (p WindowsStoreBeforePublication, returned error) {
	if before == nil || before.session == nil || before.session.store != s || session == nil || session.store != s || len(before.versions) != len(windowsStorePaths) {
		return p, ErrChanged
	}
	p.Format = "tenetora-windows-copy-before-v3"
	p.Home = s.Fingerprint()
	for n, name := range []string{".", "state", "state/go-v1", windowsStoreDirectory} {
		var root *os.Root
		var err error
		closeRoot := func() error { return nil }
		if name == "." {
			root = s.root
		} else {
			root, err = s.OpenDirectory(name)
			if err != nil {
				return p, err
			}
			closeRoot = root.Close
		}
		file, id, err := windowsPinnedDirectory(root)
		if err != nil {
			return p, errors.Join(err, closeRoot())
		}
		security, err := windowsSecuritySnapshot(file)
		err = errors.Join(err, file.Close(), closeRoot())
		if err != nil {
			return p, err
		}
		p.Directories[n] = WindowsStoreBeforeDirectory{name, id.String(), security}
	}
	for n, slot := range before.versions {
		parent, leaf, err := session.parent(slot.Path)
		if err != nil {
			return p, err
		}
		id, err := windowsStoreDirectoryID(ctx, parent)
		if err != nil {
			return p, err
		}
		pin, _, err := windowsPinnedDirectory(parent)
		if err != nil {
			return p, err
		}
		security, err := windowsSecuritySnapshot(pin)
		err = errors.Join(err, pin.Close())
		if err != nil {
			return p, err
		}
		value := WindowsStoreFinalFile{Path: slot.Path, ParentID: id, ParentSecurity: security}
		if slot.Before.Present {
			var original *windowsStoreFile
			for _, f := range before.session.files {
				if f != nil && !f.closed && f.name == path.Base(slot.Path) && f.version() == slot.Before {
					original = f
					break
				}
			}
			if original == nil {
				return p, ErrChanged
			}
			expected := slot
			expected.After = slot.Before
			expected.ParentID = id
			value, err = session.finalFile(ctx, original, expected, false)
			if err != nil {
				return p, err
			}
		} else if _, err := parent.Lstat(leaf); !errors.Is(err, fs.ErrNotExist) {
			return p, errors.Join(ErrChanged, err)
		}
		p.Files[n] = WindowsStoreBeforeFile{slot.Before.Present, value}
	}
	refs, count, expected, err := windowsBeforeReleaseReferences(ctx, before)
	if err != nil {
		return p, err
	}
	p.Releases, p.ReleaseCount = refs, count
	p.ReleaseInventory, err = s.windowsBeforeReleaseInventory(ctx, refs, count, expected)
	if err != nil {
		return p, err
	}
	p.Prepared, err = s.observePreparedSlot(ctx)
	if err != nil {
		return p, err
	}

	parent, leaf, err := session.parent(windowsStoreLock)
	if err != nil {
		return p, err
	}
	file, id, err := windowsRuntimeReadOnly(ctx, parent, leaf, false)
	if err != nil {
		return p, err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	p.LockID = id.String()
	p.LockSecurity, err = windowsSecuritySnapshot(file)
	if err != nil {
		return p, err
	}
	if err := windowsStoreNamedID(parent, leaf, p.LockID); err != nil {
		return p, err
	}
	return p, before.session.selected.check(ctx)
}

func checkWindowsBeforeControlInventory(ctx context.Context, before *WindowsReleaseStorePrevious, p WindowsStoreBeforePublication) (returned error) {
	parent, _, err := before.session.parent(windowsStoreLock)
	if err != nil {
		return err
	}
	file, id, err := windowsPinnedDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	security, err := windowsSecuritySnapshot(file)
	if err != nil || id.String() != p.Directories[3].ID || security != p.Directories[3].Security {
		return errors.Join(ErrChanged, err)
	}
	allowed := map[string]bool{"lock": true}
	if p.Files[4].Present {
		allowed["store.json"] = true
	}
	entries, err := file.ReadDir(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries) != len(allowed) {
		return ErrChanged
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] || !entry.Type().IsRegular() {
			return ErrChanged
		}
	}
	return ctx.Err()
}

// This authenticates the fixed native Before without Begin, lock acquisition,
// directory creation, recovery or any durability operation. The native reader
// must separately authenticate the complete home and immutable inventory.
func (s *Store) CheckWindowsStoreBeforePublication(ctx context.Context, original WindowsStoreBeforePublication) (returned error) {
	return s.CheckWindowsStoreBeforeWithPrepared(ctx, original, nil)
}

func (s *Store) CheckWindowsStoreBeforeWithPrepared(ctx context.Context, original WindowsStoreBeforePublication, prepared *WindowsPreparedPublication) (returned error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	before, err := s.SelectWindowsReleaseStorePrevious(ctx)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, before.Close()) }()
	check := func() error {
		if err := before.Check(ctx); err != nil {
			return err
		}
		actual, err := s.collectWindowsStoreBefore(ctx, before, before.session)
		if err != nil {
			return err
		}
		actual.Prepared = original.Prepared
		if actual != original {
			return fmt.Errorf("original copy Before changed: %w", ErrChanged)
		}
		return errors.Join(checkWindowsBeforeControlInventory(ctx, before, original), s.CheckWindowsPreparedBefore(ctx, original.Prepared, prepared))
	}
	if err := check(); err != nil {
		return err
	}
	return check()
}

func (c *WindowsReleaseStoreController) CheckBeforePublication(ctx context.Context, p WindowsStoreBeforePublication) error {
	return c.CheckBeforeWithPrepared(ctx, p, nil)
}

func (c *WindowsReleaseStoreController) CheckBeforeWithPrepared(ctx context.Context, p WindowsStoreBeforePublication, prepared *WindowsPreparedPublication) error {
	if err := c.checkBeforePublicationBase(ctx, p); err != nil {
		return err
	}
	return c.store.CheckWindowsPreparedBefore(ctx, p.Prepared, prepared)
}

func (c *WindowsReleaseStoreController) checkBeforePublicationBase(ctx context.Context, p WindowsStoreBeforePublication) error {
	actual, err := c.BeforePublication(ctx)
	if err != nil {
		return err
	}
	actual.Prepared = p.Prepared
	if actual != p {
		if actual.Format != p.Format || actual.Home != p.Home {
			return fmt.Errorf("original copy Before domain changed: %w", ErrChanged)
		}
		for n, d := range actual.Directories {
			if d != p.Directories[n] {
				return fmt.Errorf("original copy Before directory %s changed: %w", d.Path, ErrChanged)
			}
		}
		for n, f := range actual.Files {
			if f != p.Files[n] {
				return fmt.Errorf("original copy Before file %s changed: %w", f.Value.Path, ErrChanged)
			}
		}
		return fmt.Errorf("original copy Before lock changed: %w", ErrChanged)
	}
	return c.check(ctx)
}

// PublishImmutableRelease uses the same held native domain and the actual
// original Before. Only original producer checkpoints can resume a version.
func (c *WindowsReleaseStoreController) PublishImmutableRelease(ctx context.Context, image WindowsReleaseStoreImage, previous *WindowsImmutableReleaseProof, issue func(WindowsImmutableReleaseProof) error) (WindowsImmutableReleaseProof, WindowsReleaseStoreOutcome, error) {
	if err := c.BindBefore(ctx, c.before); err != nil {
		return WindowsImmutableReleaseProof{}, WindowsReleaseStoreOutcome{}, err
	}
	p, out, err := c.store.PublishWindowsImmutableRelease(ctx, image, previous, issue)
	c.last = out
	return p, out, err
}

// RecordedReleaseProof accepts only a release already named by the original
// held Before's native settlement, never a matching orphan directory.
func (c *WindowsReleaseStoreController) RecordedReleaseProof(ctx context.Context, image WindowsReleaseStoreImage) (*WindowsReleaseStoreReleaseProof, bool, error) {
	if err := c.BindBefore(ctx, c.before); err != nil {
		return nil, false, err
	}
	if len(c.before.versions) != 5 || !c.before.versions[4].Before.Present {
		// Before V2's first native settlement, only the actual original V2
		// confirmer can supply this opaque barrier for its receipt-bound member.
		if len(c.before.versions) == 5 && !c.before.versions[4].Before.Present {
			refs, count, _, err := windowsBeforeReleaseReferences(ctx, c.before)
			if err != nil {
				return nil, false, err
			}
			if count == 1 && refs[0] == image.ReleaseID {
				for _, proof := range image.ReleaseProofs {
					if proof == nil || proof.rootID != c.session.rootID || proof.barrier.ReleaseID != image.ReleaseID {
						continue
					}
					if proof.barrier.Binary.SHA256 != contentDigest(image.Binary) || proof.barrier.Manifest.SHA256 != contentDigest(image.Manifest) {
						return nil, false, ErrChanged
					}
					if err := c.session.checkReleaseBarrier(ctx, proof.barrier); err != nil {
						return nil, false, err
					}
					return proof, true, c.BindBefore(ctx, c.before)
				}
			}
		}
		return nil, false, nil
	}
	var original *windowsStoreFile
	for _, f := range c.before.session.files {
		if f != nil && !f.closed && f.name == "store.json" && f.version() == c.before.versions[4].Before {
			original = f
			break
		}
	}
	if original == nil {
		return nil, false, ErrChanged
	}
	if err := original.check(ctx); err != nil {
		return nil, false, err
	}
	state, err := decodeWindowsStoreSettlement(original.raw)
	if err != nil {
		return nil, false, err
	}
	if state.Root != c.store.Fingerprint() || state.RootID != c.session.rootID || state.StateID != c.session.stateID {
		return nil, false, ErrChanged
	}
	for _, release := range state.Releases {
		if release.ReleaseID == image.ReleaseID {
			if release.Binary.SHA256 != contentDigest(image.Binary) || release.Manifest.SHA256 != contentDigest(image.Manifest) {
				return nil, false, ErrChanged
			}
			if err := c.session.checkReleaseBarrier(ctx, release); err != nil {
				return nil, false, err
			}
			return &WindowsReleaseStoreReleaseProof{barrier: release, rootID: c.session.rootID}, true, c.BindBefore(ctx, c.before)
		}
	}
	return nil, false, nil
}
