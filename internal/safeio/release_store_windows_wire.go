package safeio

import (
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// This is a fixed Windows copy-exe activation journal, not a general file
// replacement API. Records describe observed objects and never authorize
// adoption of a subsequently selected name.
const windowsStoreDirectory = "state/go-v1/release-store"
const windowsStoreTransaction = windowsStoreDirectory + "/transaction.json"
const windowsStoreState = windowsStoreDirectory + "/store.json"
const windowsStoreLock = windowsStoreDirectory + "/lock"
const windowsStoreFormat = "tenetora-windows-release-store-v1"

var windowsStoreOperation = lazypattern.New(`^[0-9a-f]{32}$`)
var windowsStoreDigest = lazypattern.New(`^[0-9a-f]{64}$`)

type windowsStoreVersion struct {
	Present bool   `json:"present"`
	ID      string `json:"id"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}
type windowsStoreSlot struct {
	Path     string              `json:"path"`
	ParentID string              `json:"parent_id"`
	Before   windowsStoreVersion `json:"before"`
	After    windowsStoreVersion `json:"after"`
}
type windowsStoreReleaseBarrier struct {
	ReleaseID string              `json:"release_id"`
	Binary    runtimePreparedNode `json:"binary"`
	Manifest  runtimePreparedNode `json:"manifest"`
}
type windowsStoreRecord struct {
	Format         string                       `json:"format"`
	Operation      string                       `json:"operation"`
	Root           string                       `json:"root"`
	RootID         string                       `json:"root_id"`
	StateID        string                       `json:"state_id"`
	ReleaseID      string                       `json:"release_id"`
	ManifestSHA256 string                       `json:"manifest_sha256"`
	WorkerID       string                       `json:"worker_id"`
	WorkerSHA256   string                       `json:"worker_sha256"`
	OwnerPID       uint32                       `json:"owner_pid"`
	OwnerCreated   uint64                       `json:"owner_created"`
	Slots          []windowsStoreSlot           `json:"slots"`
	Releases       []windowsStoreReleaseBarrier `json:"releases"`
}
type windowsStoreSettlement struct {
	Format         string                       `json:"format"`
	Operation      string                       `json:"operation"`
	Root           string                       `json:"root"`
	RootID         string                       `json:"root_id"`
	StateID        string                       `json:"state_id"`
	ReleaseID      string                       `json:"release_id"`
	ManifestSHA256 string                       `json:"manifest_sha256"`
	Slots          []windowsStoreSlot           `json:"slots"`
	Releases       []windowsStoreReleaseBarrier `json:"releases"`
}

var windowsStorePaths = [...]string{"bin/tenetora.exe", "current", "source", "runtime-installation.json", windowsStoreState}

func windowsStoreAux(n int, old bool) string {
	p := ".new-"
	if old {
		p = ".old-"
	}
	return p + []string{"launcher", "current", "source", "receipt", "state"}[n]
}
func validWindowsStoreVersion(v windowsStoreVersion, required bool) bool {
	if !v.Present {
		return !required && v.ID == "" && v.SHA256 == "" && v.Size == 0
	}
	return privateRuntimeNativeID.MatchString(v.ID) && windowsStoreDigest.MatchString(v.SHA256) && v.Size > 0 && v.Size <= 64*1024*1024
}
func decodeWindowsStoreRecord(raw []byte) (windowsStoreRecord, error) {
	var r windowsStoreRecord
	if len(raw) > 262144 || strictjson.DecodeFields(raw, &r, "format", "operation", "root", "root_id", "state_id", "release_id", "manifest_sha256", "worker_id", "worker_sha256", "owner_pid", "owner_created", "slots", "releases") != nil || r.Format != windowsStoreFormat || !windowsStoreOperation.MatchString(r.Operation) || !windowsStoreDigest.MatchString(r.Root) || !privateRuntimeNativeID.MatchString(r.RootID) || !privateRuntimeNativeID.MatchString(r.StateID) || !privateRuntimeRelease.MatchString(r.ReleaseID) || !windowsStoreDigest.MatchString(r.ManifestSHA256) || len(r.ReleaseID) > 220 || len(r.ReleaseID) <= 65 || r.ReleaseID[len(r.ReleaseID)-64:] != r.ManifestSHA256 || !privateRuntimeNativeID.MatchString(r.WorkerID) || !windowsStoreDigest.MatchString(r.WorkerSHA256) || r.OwnerPID == 0 || r.OwnerCreated == 0 || len(r.Slots) != 5 {
		return windowsStoreRecord{}, errors.New("invalid Windows release-store journal; preserve it")
	}
	if err := checkWindowsStoreBarriers(raw, r.Releases, r.ReleaseID); err != nil {
		return windowsStoreRecord{}, err
	}
	if err := checkWindowsStoreSlots(raw, r.Slots, 5); err != nil {
		return windowsStoreRecord{}, err
	}
	if r.Slots[0].After.SHA256 != r.WorkerSHA256 {
		return windowsStoreRecord{}, ErrChanged
	}
	found := false
	for _, b := range r.Releases {
		if b.ReleaseID == r.ReleaseID {
			found = b.Binary.ID == r.WorkerID && b.Binary.SHA256 == r.WorkerSHA256
		}
	}
	if !found {
		return windowsStoreRecord{}, ErrChanged
	}
	return r, nil
}
func checkWindowsStoreSlots(raw []byte, slots []windowsStoreSlot, count int) error {
	var fields struct {
		Slots []json.RawMessage `json:"slots"`
	}
	if json.Unmarshal(raw, &fields) != nil || len(fields.Slots) != count {
		return ErrChanged
	}
	if slots[1].Before.Present != slots[2].Before.Present || slots[1].After.SHA256 != slots[2].After.SHA256 || slots[1].After.Size != slots[2].After.Size {
		return ErrChanged
	}
	for n, s := range slots {
		var exact struct {
			Path     string          `json:"path"`
			ParentID string          `json:"parent_id"`
			Before   json.RawMessage `json:"before"`
			After    json.RawMessage `json:"after"`
		}
		if (n == 0 || n == 3) && !s.Before.Present {
			return ErrChanged
		}
		if strictjson.DecodeFields(fields.Slots[n], &exact, "path", "parent_id", "before", "after") != nil || s.Path != windowsStorePaths[n] || !privateRuntimeNativeID.MatchString(s.ParentID) || !validWindowsStoreVersion(s.Before, false) || !validWindowsStoreVersion(s.After, true) {
			return ErrChanged
		}
		for _, v := range []json.RawMessage{exact.Before, exact.After} {
			var ver windowsStoreVersion
			if strictjson.DecodeFields(v, &ver, "present", "id", "sha256", "size") != nil {
				return ErrChanged
			}
		}
	}
	return nil
}
func decodeWindowsStoreSettlement(raw []byte) (windowsStoreSettlement, error) {
	var r windowsStoreSettlement
	if len(raw) > 262144 || strictjson.DecodeFields(raw, &r, "format", "operation", "root", "root_id", "state_id", "release_id", "manifest_sha256", "slots", "releases") != nil || r.Format != windowsStoreFormat || !windowsStoreOperation.MatchString(r.Operation) || !windowsStoreDigest.MatchString(r.Root) || !privateRuntimeNativeID.MatchString(r.RootID) || !privateRuntimeNativeID.MatchString(r.StateID) || !privateRuntimeRelease.MatchString(r.ReleaseID) || !windowsStoreDigest.MatchString(r.ManifestSHA256) || len(r.ReleaseID) > 220 || len(r.ReleaseID) <= 65 || r.ReleaseID[len(r.ReleaseID)-64:] != r.ManifestSHA256 || len(r.Slots) != 4 {
		return windowsStoreSettlement{}, ErrChanged
	}
	if err := checkWindowsStoreBarriers(raw, r.Releases, r.ReleaseID); err != nil {
		return windowsStoreSettlement{}, err
	}
	if err := checkWindowsStoreSlots(raw, r.Slots, 4); err != nil {
		return windowsStoreSettlement{}, err
	}
	return r, nil
}

func checkWindowsStoreBarriers(raw []byte, barriers []windowsStoreReleaseBarrier, active string) error {
	var fields struct {
		Releases []json.RawMessage `json:"releases"`
	}
	if json.Unmarshal(raw, &fields) != nil || len(barriers) == 0 || len(barriers) > 64 || len(fields.Releases) != len(barriers) {
		return ErrChanged
	}
	seen := map[string]bool{}
	versions := map[string]string{}
	found := false
	for n, b := range barriers {
		var exact struct {
			ReleaseID string          `json:"release_id"`
			Binary    json.RawMessage `json:"binary"`
			Manifest  json.RawMessage `json:"manifest"`
		}
		if strictjson.DecodeFields(fields.Releases[n], &exact, "release_id", "binary", "manifest") != nil || !privateRuntimeRelease.MatchString(b.ReleaseID) || len(b.ReleaseID) > 220 || seen[b.ReleaseID] {
			return ErrChanged
		}
		if len(b.ReleaseID) <= 65 || b.Manifest.SHA256 != b.ReleaseID[len(b.ReleaseID)-64:] {
			return ErrChanged
		}
		version := b.ReleaseID[:len(b.ReleaseID)-65]
		manifestSHA := b.ReleaseID[len(b.ReleaseID)-64:]
		if prior := versions[version]; prior != "" && prior != manifestSHA {
			return ErrChanged
		}
		versions[version] = manifestSHA
		seen[b.ReleaseID] = true
		found = found || b.ReleaseID == active
		for i, node := range []runtimePreparedNode{b.Binary, b.Manifest} {
			rawNode := exact.Binary
			expected := "releases/" + b.ReleaseID + "/bin/tenetora.exe"
			if i == 1 {
				rawNode = exact.Manifest
				expected = "releases/" + b.ReleaseID + "/manifest.json"
			}
			var selected runtimePreparedNode
			if strictjson.DecodeFields(rawNode, &selected, "path", "id", "sha256", "size", "write_time", "change_time", "attributes") != nil || node.Path != expected || !privateRuntimeNativeID.MatchString(node.ID) || !windowsStoreDigest.MatchString(node.SHA256) || node.Size <= 0 || node.Size > 64*1024*1024 || node.WriteTime <= 0 || node.ChangeTime <= 0 {
				return ErrChanged
			}
		}
	}
	if !found {
		return ErrChanged
	}
	return nil
}

const windowsOccupationLimitNS = int64(60 * 1000 * 1000 * 1000)

type WindowsOccupationTransfer struct {
	Invocation string `json:"invocation"`
	Transfer   string `json:"transfer"`
	LimitNS    int64  `json:"limit_ns"`
	SpentNS    int64  `json:"spent_ns"`
}
type windowsOccupationTransfer = WindowsOccupationTransfer

func validWindowsOccupationTransfer(t windowsOccupationTransfer) bool {
	return windowsStoreOperation.MatchString(t.Invocation) && windowsStoreOperation.MatchString(t.Transfer) && t.LimitNS > 0 && t.LimitNS <= windowsOccupationLimitNS && t.SpentNS >= 0 && t.SpentNS < t.LimitNS
}

type windowsStoreHandoff struct {
	Format        string                     `json:"format"`
	Root          string                     `json:"root"`
	RootID        string                     `json:"root_id"`
	StateID       string                     `json:"state_id"`
	Operation     string                     `json:"operation"`
	RecordSHA     string                     `json:"record_sha256"`
	ParentPID     uint32                     `json:"parent_pid"`
	ParentCreated uint64                     `json:"parent_created"`
	WorkerID      string                     `json:"worker_id"`
	WorkerSHA     string                     `json:"worker_sha256"`
	Owner         json.RawMessage            `json:"owner,omitempty"`
	Budget        *WindowsOccupationTransfer `json:"budget,omitempty"`
}

const windowsStoreHandoffMaxBytes = 65536

func decodeWindowsStoreHandoff(raw []byte) (windowsStoreHandoff, error) {
	var h windowsStoreHandoff
	var kind struct{ Format string }
	if json.Unmarshal(raw, &kind) != nil {
		return h, ErrChanged
	}
	fields := []string{"format", "root", "root_id", "state_id", "operation", "record_sha256", "parent_pid", "parent_created", "worker_id", "worker_sha256"}
	if kind.Format == "tenetora-windows-store-handoff-v3" {
		fields = append(fields, "owner", "budget")
	} else if kind.Format == "tenetora-windows-store-handoff-v2" {
		fields = append(fields, "owner")
	} else if kind.Format != "tenetora-windows-store-handoff-v1" {
		return h, ErrChanged
	}
	if len(raw) > windowsStoreHandoffMaxBytes || strictjson.DecodeFields(raw, &h, fields...) != nil || !windowsStoreDigest.MatchString(h.Root) || !privateRuntimeNativeID.MatchString(h.RootID) || !privateRuntimeNativeID.MatchString(h.StateID) || !windowsStoreOperation.MatchString(h.Operation) || !windowsStoreDigest.MatchString(h.RecordSHA) || h.ParentPID == 0 || h.ParentCreated == 0 || !privateRuntimeNativeID.MatchString(h.WorkerID) || !windowsStoreDigest.MatchString(h.WorkerSHA) {
		return windowsStoreHandoff{}, ErrChanged
	}
	if kind.Format == "tenetora-windows-store-handoff-v2" || kind.Format == "tenetora-windows-store-handoff-v3" {
		var owner any
		if len(h.Owner) == 0 || len(h.Owner) > 32768 || strictjson.DecodeBounded(h.Owner, &owner, 32768) != nil || owner == nil {
			return windowsStoreHandoff{}, ErrChanged
		}
	}
	if kind.Format == "tenetora-windows-store-handoff-v3" && (h.Budget == nil || !validWindowsOccupationTransfer(*h.Budget)) {
		return windowsStoreHandoff{}, ErrChanged
	}
	return h, nil
}

// WindowsReleaseStoreHandoffError records whether CreateProcess completed.
// Later release, readiness or close uncertainty must not erase that fact.
type WindowsReleaseStoreHandoffError struct {
	Started bool
	Cause   error
}

func (e *WindowsReleaseStoreHandoffError) Error() string {
	phase := "not-started"
	if e.Started {
		phase = "created-unconfirmed"
	}
	return "Windows release-store handoff " + phase + ": " + e.Cause.Error()
}
func (e *WindowsReleaseStoreHandoffError) Unwrap() error { return e.Cause }

func (e *WindowsReleaseStoreHandoffError) HandoffCreated() bool { return e.Started }

// Creation observations are diagnostic facts, never serialized cleanup or
// adoption authority. Known originals carry their actual full native IDs;
// uncertain paths deliberately confer no ownership.
type windowsStoreCreated struct {
	Path string `json:"path"`
	ID   string `json:"id"`
}
type windowsStoreCreationFacts struct {
	Created   []windowsStoreCreated `json:"created"`
	Uncertain []string              `json:"uncertain"`
}

func (f *windowsStoreCreationFacts) known(name, id string) {
	for _, p := range f.Created {
		if p.Path == name {
			return
		}
	}
	f.Created = append(f.Created, windowsStoreCreated{name, id})
}
func (f *windowsStoreCreationFacts) unknown(name string) {
	for _, p := range f.Uncertain {
		if p == name {
			return
		}
	}
	f.Uncertain = append(f.Uncertain, name)
}
func (f windowsStoreCreationFacts) hasCreated() bool   { return len(f.Created) > 0 }
func (f windowsStoreCreationFacts) hasUncertain() bool { return len(f.Uncertain) > 0 }
func (f windowsStoreCreationFacts) recoveryPath() string {
	if len(f.Uncertain) > 0 {
		return f.Uncertain[len(f.Uncertain)-1]
	}
	if len(f.Created) > 0 {
		return f.Created[len(f.Created)-1].Path
	}
	return ""
}
func validWindowsStoreCreationPath(name string) bool {
	if name == "state" || name == "state/go-v1" || name == windowsStoreDirectory || name == windowsStoreLock || name == windowsStoreTransaction {
		return true
	}
	for n := range windowsStorePaths {
		if name == windowsStoreDirectory+"/"+windowsStoreAux(n, false) {
			return true
		}
	}
	return false
}
func decodeWindowsStoreCreationFacts(raw []byte) (windowsStoreCreationFacts, error) {
	var f windowsStoreCreationFacts
	if len(raw) > 8192 || strictjson.DecodeFields(raw, &f, "created", "uncertain") != nil || len(f.Created)+len(f.Uncertain) > 10 {
		return f, ErrChanged
	}
	seen := map[string]bool{}
	var fields struct {
		Created []json.RawMessage `json:"created"`
	}
	if json.Unmarshal(raw, &fields) != nil {
		return f, ErrChanged
	}
	for n, p := range f.Created {
		var exact windowsStoreCreated
		if strictjson.DecodeFields(fields.Created[n], &exact, "path", "id") != nil || !validWindowsStoreCreationPath(p.Path) || p.ID != "" && !privateRuntimeNativeID.MatchString(p.ID) || seen[p.Path] {
			return f, ErrChanged
		}
		seen[p.Path] = true
	}
	for _, p := range f.Uncertain {
		if !validWindowsStoreCreationPath(p) || seen[p] {
			return f, ErrChanged
		}
		seen[p] = true
	}
	return f, nil
}
func (f windowsStoreCreationFacts) MarshalJSON() ([]byte, error) {
	created, uncertain := f.Created, f.Uncertain
	if created == nil {
		created = []windowsStoreCreated{}
	}
	if uncertain == nil {
		uncertain = []string{}
	}
	return json.Marshal(struct {
		Created   []windowsStoreCreated `json:"created"`
		Uncertain []string              `json:"uncertain"`
	}{created, uncertain})
}
