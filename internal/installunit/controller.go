package installunit

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// controllerSelection qualifies only one existing private metadata controller.
// It never authenticates a target resource or authorizes surface publication.
type controllerSelection struct {
	unit, transactions *safeio.MetadataVersion
	inputs             map[string]*wire
}

func (c *controllerSelection) close() {
	if c == nil {
		return
	}
	if c.unit != nil {
		_ = c.unit.Close()
	}
	if c.transactions != nil {
		_ = c.transactions.Close()
	}
	for _, w := range c.inputs {
		w.close()
	}
}
func (c *controllerSelection) check(ctx context.Context, s *selected) error {
	if err := c.unit.Check(ctx, s.home, s.unitDir); err != nil {
		return err
	}
	if err := c.transactions.Check(ctx, s.home, s.unitDir+"/transactions"); err != nil {
		return err
	}
	for name, w := range c.inputs {
		if w.version != nil {
			if err := w.version.Check(ctx, s.home, name); err != nil {
				return err
			}
		}
	}
	return s.checkRoots(ctx, false)
}
func (s *selected) selectController(ctx context.Context) (selectedController *controllerSelection, returned error) {
	c := &controllerSelection{inputs: map[string]*wire{}}
	defer func() {
		if returned != nil {
			c.close()
		}
	}()
	var err error
	c.unit, err = s.home.SelectMetadata(ctx, s.unitDir, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	c.transactions, err = s.home.SelectMetadata(ctx, s.unitDir+"/transactions", safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	for _, m := range []*safeio.MetadataVersion{c.unit, c.transactions} {
		facts, err := m.Facts()
		if err != nil || !privateFactsMatch(facts, "directory", 0700) {
			return nil, ErrConflict
		}
	}
	if err := c.check(ctx, s); err != nil {
		return nil, err
	}
	entries, err := s.home.ReadDirBounded(ctx, s.unitDir+"/transactions", maxTransactions)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, ErrConflict
	}
	if err := c.check(ctx, s); err != nil {
		return nil, err
	}
	unterminated := []intent{}
	authenticated := []intent{}
	for _, entry := range entries {
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			return nil, ErrConflict
		}
		name := s.intentPath(entry.Name())
		w, err := readWire(ctx, s.home, name)
		if err != nil {
			return nil, err
		}
		c.inputs[name] = w
		i, err := s.decodeIntent(w.raw, entry.Name())
		if err != nil {
			return nil, err
		}
		tName := s.terminalPath(entry.Name())
		tw, err := readWire(ctx, s.home, tName)
		if err != nil {
			return nil, err
		}
		c.inputs[tName] = tw
		if tw.present {
			if _, err := s.decodeTerminal(tw.raw, entry.Name(), i, digest(w.raw)); err != nil {
				return nil, err
			}
			authenticated = append(authenticated, i)
		} else {
			unterminated = append(unterminated, i)
		}
	}
	for _, i := range unterminated {
		valid := i.Source == s.executionIdentity && s.controllerCurrentResourcesMatch(ctx, i)
		if i.MachineRestore != nil {
			issued, _, restoreErr := s.machineRestorePair(i.MachineRestore)
			valid = restoreErr == nil && i.Source == issued.Source
		}
		for _, known := range authenticated {
			valid = valid || i.Source == known.Source && s.controllerHistoricalResourcesMatch(i, known)
		}
		if !valid {
			return nil, ErrConflict
		}
	}
	floor, err := s.floor(ctx)
	if err != nil {
		return nil, err
	}
	if s.options.Action == "update" && floor.Revision == 0 && (s.zcode == nil || s.zcode.transfer == nil) {
		return nil, ErrConflict
	}
	// Pending is deliberately distinct from absent. Existing selected private
	// unit/immutable inputs allow only exact ordinary-controller recovery.
	w, err := readWire(ctx, s.home, s.operationPath)
	if err == nil {
		if !w.present {
			w.close()
			return nil, ErrConflict
		}
		c.inputs[s.operationPath] = w
		op, err := s.decodeOperation(w.raw)
		if err != nil {
			return nil, err
		}
		iw := c.inputs[s.intentPath(op.ID)]
		if iw == nil || digest(iw.raw) != op.IntentSHA256 {
			return nil, ErrConflict
		}
		i, err := s.decodeIntent(iw.raw, op.ID)
		if err != nil || s.operationIntent(&op, i) != nil {
			return nil, ErrConflict
		}
	} else if !errors.Is(err, safeio.ErrFixedPending) {
		return nil, err
	}
	return c, nil
}

func sameResourceVersions(a, b []resource) bool {
	if len(a) != len(b) {
		return false
	}
	for n, value := range a {
		if value.Path != b[n].Path || value.SHA256 != b[n].SHA256 || value.Mode != b[n].Mode {
			return false
		}
	}
	return true
}

func (s *selected) selectedPrimaryPresent() (bool, error) {
	if s.dsh != nil && s.dsh.mode == "skills-only" {
		return false, nil
	}
	// A shared Cursor file may contain only user configuration. Its presence
	// is never evidence that a private installer controller already exists.
	if s.options.Tool == "cursor" {
		return false, nil
	}
	if !runtimeAdapter(s.options.Tool) && s.dsh == nil {
		return false, nil
	}
	_, err := s.target.EntryKind(s.primaryRuntimePath())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil && !errors.Is(err, safeio.ErrFixedPending) {
		return false, err
	}
	return true, nil
}
func (s *selected) recoverController(ctx context.Context) error {
	if s.controllerRecovered {
		return nil
	}
	if _, err := s.home.RecoverFixed(ctx, s.operationPath); err != nil {
		return err
	}
	s.controllerRecovered = true
	return nil
}
