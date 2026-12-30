package installownership

import (
	"context"
	"errors"
	"runtime"
	"sort"

	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// Only the fixed native execution set retains handles. Neither opaque data nor
// the potentially thousands of legacy source entries acquire per-entry FDs.
const maxNativeWitnesses = 20

type metadataWitness struct {
	path    string
	purpose safeio.MetadataPurpose
	version *safeio.MetadataVersion
}
type nativeWitnesses struct {
	limit    int
	store    *safeio.Store
	metadata map[string]metadataWitness
	inputs   map[string]*safeio.InputVersion
}

func newNativeWitnesses(store *safeio.Store) *nativeWitnesses {
	return &nativeWitnesses{limit: maxNativeWitnesses, store: store, metadata: map[string]metadataWitness{}, inputs: map[string]*safeio.InputVersion{}}
}

func (w *nativeWitnesses) selectMetadata(ctx context.Context, name string, purpose safeio.MetadataPurpose) (*safeio.MetadataVersion, error) {
	key := name + "/observe"
	if purpose == safeio.MetadataPrivateOwned {
		key = name + "/owned"
	}
	if v, ok := w.metadata[key]; ok {
		if err := v.version.Check(ctx, w.store, name); err != nil {
			return nil, err
		}
		return v.version, nil
	}
	limit := w.limit
	if limit == 0 {
		limit = maxNativeWitnesses
	}
	if len(w.metadata) >= limit {
		return nil, errors.New("native metadata witness set exceeds its fixed bound")
	}
	version, err := w.store.SelectMetadata(ctx, name, purpose)
	if err != nil {
		return nil, err
	}
	w.metadata[key] = metadataWitness{name, purpose, version}
	return version, nil
}

func (w *nativeWitnesses) check(ctx context.Context) error {
	keys := []string{}
	for key := range w.metadata {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		v := w.metadata[key]
		if err := v.version.Check(ctx, w.store, v.path); err != nil {
			return err
		}
	}
	keys = keys[:0]
	for key := range w.inputs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := w.inputs[key].Check(ctx, w.store, key); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (w *nativeWitnesses) close() error {
	var err error
	for _, version := range w.inputs {
		err = errors.Join(err, version.Close())
	}
	for _, version := range w.metadata {
		err = errors.Join(err, version.version.Close())
	}
	return errors.Join(err, w.store.Close())
}

func (i *inspection) nativeCandidate(name string) bool {
	if name == "." || name == "bin" || name == "releases" || name == nativeinstall.ReceiptPath || i.storeV3 && (name == "current" || name == "source") {
		return true
	}
	if i.release != "" {
		base := "releases/" + i.release
		if name == base || name == base+"/bin" || name == base+"/manifest.json" || name == base+"/bin/tenetora" || name == base+"/bin/tenetora.exe" {
			return true
		}
	}
	// The same-named Windows entry is not an owned/selected native copy until
	// a verified source receipt actually asks the byte consumer to select it.
	return false
}

func (i *inspection) observeNative(name string) error {
	res := i.resources[name]
	if res == nil || res.Kind != "file" && res.Kind != "directory" || res.Ownership == Redirected || !i.nativeCandidate(name) {
		return nil
	}
	_, err := i.witness.selectMetadata(i.ctx, name, safeio.MetadataObserve)
	return err
}

func (i *inspection) nativeOwned(name string, mode uint32) bool {
	res := i.resources[name]
	if res == nil || res.Kind != "file" && res.Kind != "directory" || res.Ownership == Redirected {
		return false
	}
	version, err := i.witness.selectMetadata(i.ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return false
	}
	facts, err := version.Facts()
	if err != nil || !facts.OwnerVerified || facts.Kind != res.Kind {
		return false
	}
	return runtime.GOOS == "windows" || res.Mode == mode
}

func (i *inspection) nativeBytePath(name string) bool {
	if name == nativeinstall.ReceiptPath || name == "bin/tenetora.exe" || i.storeV3 && (name == "current" || name == "source") {
		return true
	}
	if i.release == "" {
		return false
	}
	base := "releases/" + i.release
	return name == base+"/manifest.json" || name == base+"/bin/tenetora" || name == base+"/bin/tenetora.exe"
}
