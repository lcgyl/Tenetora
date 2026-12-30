package installunit

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func machineZcodeProfileRoute(o Options) bool {
	return zcodeGlobal(o.Tool, o.Scope) && environmentstatus.SDKEnvironmentValue(o.Environment, "ZCODE_HOME") != "" &&
		environmentstatus.SDKEnvironmentValue(o.Environment, "ZCODE_STORAGE_DIR") == ""
}

func observeMissingMachineZcodeProfile(ctx context.Context, o Options) (_ []machineAuthoredBefore, returned error) {
	parent, err := zcodeStoreParent(ctx, o)
	if err != nil {
		return nil, err
	}
	store, err := safeio.Open(parent)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	input, err := selectZcodePolicy(ctx, o)
	if err != nil {
		return nil, err
	}
	defer input.close()
	target, err := filepath.Rel(store.Path(), o.TargetRoot)
	if err != nil || !canonicalZcodeRelative(filepath.ToSlash(target)) {
		return nil, errors.Join(ErrConflict, err)
	}
	s := &selected{options: o, target: store, zcode: input, binding: binding{Target: filepath.ToSlash(target)}}
	return s.captureMachineAuthoredDocuments(ctx, s.zcodeDocumentNames())
}

func sameMachineZcodeSpec(a, b *zcodeSpec) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func (s *selected) checkMachineZcode(ctx context.Context, b MachineBefore) error {
	if s.zcode == nil {
		if len(b.ZCodeDocuments) != 0 {
			return ErrConflict
		}
		return nil
	}
	if len(b.ZCodeDocuments) > 2 {
		return ErrConflict
	}
	if err := s.checkZcodeSDK(ctx); err != nil {
		return err
	}
	for _, name := range s.zcodeDocumentNames() {
		if err := machineAuthoredDocumentAt(b.ZCodeDocuments, name).check(ctx, s.target, name, s.resourceLimit(name)); err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) machineZcodeIssued(i *zcodeIntent, b MachineBefore) bool {
	if s.zcode == nil || i == nil || i.MissingCache != b.ZCodeMissingCache || len(i.Documents) != 2 {
		return false
	}
	expected := s.zcodeDocumentNames()
	matched := 0
	for _, document := range i.Documents {
		facts := machineAuthoredDocumentAt(b.ZCodeDocuments, document.Path)
		if document.Path != expected[document.Kind] || !facts.matches(document.Before) {
			return false
		}
		delete(expected, document.Kind)
		if facts != nil {
			matched++
		}
	}
	return len(expected) == 0 && matched == len(b.ZCodeDocuments)
}
