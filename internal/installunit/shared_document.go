package installunit

import (
	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/dshintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/zcodeintegration"
)

// Only these named host documents contain foreign user fields. Their managed
// projection is checked separately; a new transaction binds the actual current
// file and its mode/native identity as Before, rather than borrowing an older
// receipt's whole-file proof.
func (s *selected) sharedDocument(name string) bool {
	return s.codexProjectDocument(name) || s.dshPatch(name) || s.cursorHooks(name) || s.claudeDocument(name) || s.codexDocument(name) || s.zcodeDocument(name)
}

func (s *selected) sharedBefore(i intent, name string) (*safeio.PublicationProof, bool) {
	if before, ok := s.codexProjectDocumentBefore(i, name); ok {
		return before, true
	}
	if s.dshPatch(name) && i.DSH != nil && i.DSH.Spec.Mode == "native" {
		return i.DSH.Before, true
	}
	if s.cursorHooks(name) && i.Cursor != nil {
		return i.Cursor.Before, true
	}
	if s.claudeDocument(name) && i.Claude != nil {
		return s.claudeBeforeFromIntent(i, name), true
	}
	if s.codexDocument(name) && i.Codex != nil {
		return i.Codex.Document.Before, true
	}
	if s.zcodeDocument(name) && i.ZCode != nil {
		for _, document := range i.ZCode.Documents {
			if document.Path == name {
				return document.Before, true
			}
		}
	}
	return nil, false
}

// The existing user config contract is four MiB; package skill/hook resources
// keep their smaller original bound. A proof cannot choose a larger limit.
func (s *selected) resourceLimit(name string) int64 {
	if s.dshPatch(name) {
		return dshintegration.MaxPatchBytes
	}
	if s.codexDocument(name) {
		return codexintegration.MaxConfigBytes
	}
	if s.zcodeDocument(name) {
		return zcodeintegration.MaxMetadataBytes
	}
	return maxFileBytes
}
