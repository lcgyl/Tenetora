package githooks

import (
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"path"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const operationFormat = "tenetora-go-git-hooks-operation-v1"

var journalDigest = lazypattern.New(`^[0-9a-f]{64}$`)
var journalIdentity = lazypattern.New(`^(unix-[0-9a-f]+-[0-9a-f]+|windows-v1-[0-9a-f]{16}-[0-9a-f]{32})$`)
var journalHookBackup = lazypattern.New(`^\.tenetora-(original|managed-backup)-[0-9a-f]{32}-(pre-commit|commit-msg)$`)
var journalLegacyBackup = lazypattern.New(`^\.tenetora/state/commit-hooks-legacy-[0-9a-f]{32}\.json$`)
var journalAnchor = lazypattern.New(`^\.tenetora-init-pub-[0-9a-f]{32}$`)
var journalTemporary = lazypattern.New(`^\.tenetora-write-[0-9a-f]{32}$`)

// decodeJournal is the one document/ownership contract shared by status,
// binding, mutation and recovery. These are bounded domain metadata checks;
// safeio still validates the actual anchored filesystem versions before writes.
func decodeJournal(raw []byte, root string) (operationJournal, error) {
	var value operationJournal
	var fields map[string]json.RawMessage
	if strictjson.Decode(raw, &fields) != nil {
		return value, errors.New("invalid Hook operation metadata; preserved")
	}
	keys := []string{"format", "root_sha256", "hooks_root_sha256", "status", "entries"}
	if _, exists := fields["git_common_sha256"]; exists {
		keys = append(keys, "git_common_sha256")
	}
	for _, key := range []string{"machine_before", "converged"} {
		if _, exists := fields[key]; exists {
			keys = append(keys, key)
		}
	}
	if strictjson.DecodeFields(raw, &value, keys...) != nil {
		return value, errors.New("incomplete Hook operation metadata; preserved")
	}
	var entries []json.RawMessage
	if strictjson.Decode(fields["entries"], &entries) != nil || entries == nil {
		return value, errors.New("invalid Hook operation entry inventory; preserved")
	}
	for _, rawEntry := range entries {
		var entryFields map[string]json.RawMessage
		if strictjson.Decode(rawEntry, &entryFields) != nil {
			return value, errors.New("invalid Hook operation entry; preserved")
		}
		entryKeys := []string{"store", "path"}
		if _, exists := entryFields["removal"]; exists {
			entryKeys = append(entryKeys, "removal")
		}
		for _, name := range []string{"previous", "current"} {
			if proof, exists := entryFields[name]; exists {
				entryKeys = append(entryKeys, name)
				var decoded safeio.PublicationProof
				keys := []string{"format", "root_sha256", "path", "temporary", "anchor", "parent_id", "file_id", "content_sha256", "mode"}
				var proofFields map[string]json.RawMessage
				if strictjson.Decode(proof, &proofFields) != nil {
					return value, errors.New("invalid Hook publication fields; preserved")
				}
				for _, optional := range []string{"native_profile", "generation"} {
					if _, exists := proofFields[optional]; exists {
						keys = append(keys, optional)
					}
				}
				if strictjson.DecodeFields(proof, &decoded, keys...) != nil {
					return value, errors.New("invalid Hook publication metadata; preserved")
				}
			}
		}
		var decoded operationEntry
		if strictjson.DecodeFields(rawEntry, &decoded, entryKeys...) != nil {
			return value, errors.New("incomplete Hook operation entry; preserved")
		}
	}
	return value, validateJournal(value, root)
}

func validateJournal(value operationJournal, root string) error {
	invalid := func() error {
		return errors.New("Hook operation metadata ownership or terminal shape is invalid; preserved")
	}
	if value.Format != operationFormat || !journalDigest.MatchString(root) || value.Root != root || value.Entries == nil || len(value.Entries) > 12 {
		return invalid()
	}
	if value.Status != "applying" && value.Status != "committed" && value.Status != "rolled-back" {
		return invalid()
	}
	if value.MachineBefore != nil && (!value.Converged || value.MachineBefore.Format != "tenetora-go-publication-v1" ||
		!journalDigest.MatchString(value.MachineBefore.SHA) || safeio.ValidateComponent(value.MachineBefore.Path) != nil) {
		return invalid()
	}
	if value.HooksRoot == "" {
		if value.CommonSHA != "" {
			return invalid()
		}
	} else if !journalDigest.MatchString(value.HooksRoot) || !journalDigest.MatchString(value.CommonSHA) {
		return invalid()
	}
	seen := map[string]bool{}
	for _, entry := range value.Entries {
		key := entry.Store + "\x00" + entry.Path
		if seen[key] || !validOperationEntry(entry) {
			return invalid()
		}
		seen[key] = true
		if entry.Removal != nil && (value.MachineBefore == nil || entry.Previous != nil || entry.Current == nil ||
			entry.Removal.Original != entry.Path || entry.Removal.SHA256 != entry.Current.SHA || safeio.ValidateRemovalProof(*entry.Removal) != nil) {
			return invalid()
		}
		owner := value.Root
		if entry.Store == "hooks" {
			owner = value.HooksRoot
			if owner == "" {
				return invalid()
			}
		}
		for _, proof := range []*safeio.PublicationProof{entry.Previous, entry.Current} {
			if proof == nil {
				continue
			}
			anchor, temporary := path.Base(proof.Anchor), path.Base(proof.Temporary)
			if parent := path.Dir(entry.Path); parent != "." {
				anchor = parent + "/" + anchor
				temporary = parent + "/" + temporary
			}
			if proof.Format != "tenetora-go-publication-v1" || proof.Root != owner || proof.Path != entry.Path || !journalDigest.MatchString(proof.SHA) || proof.Generation != "" && !journalDigest.MatchString(proof.Generation) || proof.Mode > 0777 || !journalIdentity.MatchString(proof.FileID) || !journalIdentity.MatchString(proof.ParentID) || proof.Anchor != anchor || proof.Temporary != temporary || !journalAnchor.MatchString(path.Base(proof.Anchor)) || !journalTemporary.MatchString(path.Base(proof.Temporary)) {
				return invalid()
			}
		}
		if entry.Previous != nil && entry.Current != nil && entry.Previous.ParentID != entry.Current.ParentID {
			return invalid()
		}
		if value.Status == "committed" && entry.Current == nil {
			return invalid()
		}
	}
	if value.Status == "committed" {
		if !seen["project\x00"+StatePath] || !value.Converged && !seen["project\x00.tenetora/.gitignore"] {
			return invalid()
		}
		if value.HooksRoot != "" && !value.Converged && (!seen["hooks\x00pre-commit"] || !seen["hooks\x00commit-msg"]) {
			return invalid()
		}
	}
	return nil
}

// Terminal metadata for a previously selected different Hook directory is
// historical data. Matching current stores must also match their Git owner;
// an applying journal always needs exactly those selected recovery stores.
func validateJournalStores(value operationJournal, hooksRoot, commonSHA string, requireCurrent bool) error {
	if value.HooksRoot == "" {
		return nil
	}
	if value.HooksRoot != hooksRoot {
		if !requireCurrent && value.Status != "applying" {
			return nil
		}
		return errors.New("pending Hook operation belongs to another selected directory; preserved")
	}
	if value.CommonSHA != commonSHA {
		return errors.New("Hook operation Git common ownership changed; preserved")
	}
	return nil
}

func validOperationEntry(entry operationEntry) bool {
	if entry.Store == "project" {
		return entry.Path == StatePath || entry.Path == ".tenetora/.gitignore" || journalLegacyBackup.MatchString(entry.Path)
	}
	return entry.Store == "hooks" && (entry.Path == "pre-commit" || entry.Path == "commit-msg" || journalHookBackup.MatchString(entry.Path))
}
