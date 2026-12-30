package installunit

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const dshLocatorName = "dsh-target.json"
const dshLocatorFormat = "tenetora-go-dsh-target-v1"

type dshLocator struct {
	Format string `json:"format"`
	UnitID string `json:"unit_id"`
	Target string `json:"target"`
}

// A locator supplies a path for discovery. Live target checks and the
// committed installation record still determine ownership.
func readDSHLocator(ctx context.Context, home *safeio.Store, unit string, b binding) (string, error) {
	name := path.Join(unit, dshLocatorName)
	w, err := readWire(ctx, home, name)
	if err != nil {
		return "", err
	}
	defer w.close()
	if !w.present {
		return "", nil
	}
	var loc dshLocator
	if strictjson.DecodeFields(w.raw, &loc, "format", "unit_id", "target") != nil ||
		loc.Format != dshLocatorFormat || loc.UnitID != b.UnitID || !filepath.IsAbs(loc.Target) ||
		filepath.Base(loc.Target) != b.Target || digest([]byte(filepath.Dir(loc.Target))) != b.StoreSHA256 {
		return "", ErrRecovery
	}
	target, err := installregistry.NormalizePath(loc.Target, "")
	if err != nil || target != loc.Target {
		return "", errors.Join(ErrRecovery, err)
	}
	if err := w.version.Check(ctx, home, name); err != nil {
		return "", err
	}
	return target, nil
}

// The unit's target and home locks are held before recording its locator.
// A locator left by an interrupted first install supplies no installed unit.
func (s *selected) ensureDSHLocator(ctx context.Context) error {
	existing, err := readDSHLocator(ctx, s.home, s.unitDir, s.binding)
	if err != nil {
		return err
	}
	if existing == "" {
		if err := s.checkRoots(ctx, true); err != nil {
			return err
		}
		value := dshLocator{Format: dshLocatorFormat, UnitID: s.binding.UnitID, Target: s.options.TargetRoot}
		err = s.home.PublishNewContext(ctx, path.Join(s.unitDir, dshLocatorName), append(encode(value), '\n'))
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		existing, err = readDSHLocator(ctx, s.home, s.unitDir, s.binding)
	}
	if err != nil || existing != s.options.TargetRoot {
		return errors.Join(ErrRecovery, err)
	}
	return nil
}
