//go:build windows

package nativeinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *StoreSelection) SelectWindowsCurrentRetirement(ctx context.Context) (result WindowsCurrentRetirement, err error) {
	if err := s.Check(ctx); err != nil {
		return result, err
	}
	i := s.inspection
	selected, ok := i.platformStore.(*windowsCurrentStoreInspection)
	if !ok || selected.state.Pending != nil {
		return result, safeio.ErrChanged
	}
	state := selected.state
	result.ParentOrigin, err = selectWindowsParentOriginRetirement(ctx, i, selected)
	if err != nil {
		return result, err
	}
	add := func(proof safeio.SymlinkProof, location string) error {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		p, err := i.store.SelectWindowsDirectoryRetirement(ctx, proof, location, ".tenetora-write-"+hex.EncodeToString(nonce[:]))
		if err != nil {
			return err
		}
		result.Directories = append(result.Directories, p)
		return nil
	}
	for index, proof := range state.History[:len(state.History)-1] {
		if err := add(proof, state.History[index+1].PreviousTemporary); err != nil {
			return result, err
		}
	}
	for _, proof := range []safeio.SymlinkProof{*state.Source, *state.Bin, *state.Current} {
		if err := add(proof, proof.Path); err != nil {
			return result, err
		}
	}
	for _, p := range []*safeio.PublicationProof{state.Receipt, state.Descriptor} {
		if p == nil {
			return result, safeio.ErrChanged
		}
		result.Publications = append(result.Publications, *p)
	}
	return result, s.Check(ctx)
}
