package installcoord

import (
	"errors"
	"github.com/lcgyl/tenetora/internal/safeio"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
)

// WindowsOriginReference is the original issuer's frozen publication facts.
// It does not itself create an exclusion or grant ownership by filename.
type WindowsOriginReference struct {
	Format    string                        `json:"format"`
	Parent    string                        `json:"parent"`
	Home      string                        `json:"home"`
	RootID    string                        `json:"root_id"`
	Manifest  string                        `json:"manifest"`
	Lock      safeio.WindowsRetirementFile  `json:"lock"`
	Before    safeio.PublicationProof       `json:"before"`
	After     safeio.PublicationProof       `json:"after"`
	Confirmed bool                          `json:"confirmed"`
	Native    *safeio.WindowsRetirementFile `json:"native,omitempty"`
}

type OriginRetirementAlias struct {
	Path     string `json:"path"`
	Present  bool   `json:"present"`
	Disposed bool   `json:"disposed"`
}

// ParentOriginRetirement owns only the final original publication's exact
// alias group. Historical records and the containing parent are preserved.
type ParentOriginRetirement struct {
	Format    string                       `json:"format"`
	Parent    string                       `json:"parent"`
	Home      string                       `json:"home"`
	Directory string                       `json:"directory"`
	Reference WindowsOriginReference       `json:"reference"`
	Aliases   []OriginRetirementAlias      `json:"aliases"`
	Current   safeio.WindowsRetirementFile `json:"current"`
	Started   bool                         `json:"started"`
	Retired   bool                         `json:"retired"`
}

const ParentOriginRetirementFormat = "tenetora-windows-parent-origin-retirement-v1"

var originNativeID = regexp.MustCompile(`^windows-v1-[0-9a-f]{16}-[0-9a-f]{32}$`)
var originDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validOriginNative(file safeio.WindowsRetirementFile) bool {
	if !originNativeID.MatchString(file.ID) || !originDigest.MatchString(file.SHA256) || !originDigest.MatchString(file.Security) || file.Creation <= 0 || file.Write <= 0 || file.Change <= 0 || file.OriginalChange <= 0 || file.Size < 0 || file.Size > 1024*1024 || file.Attributes&(0x10|0x400) != 0 || len(file.Parents) != 1 || file.Parents[0].Path != "." || !originNativeID.MatchString(file.Parents[0].ID) || !originDigest.MatchString(file.Parents[0].Security) {
		return false
	}
	return true
}

func (r ParentOriginRetirement) Validate(parent *safeio.Store, home, directory string) error {
	ref := r.Reference
	if !originNativeID.MatchString(directory) || !originNativeID.MatchString(r.Directory) || !originNativeID.MatchString(ref.RootID) || !originDigest.MatchString(ref.Manifest) {
		return safeio.ErrChanged
	}
	name := ".tenetora-go-current-origin-" + maintenanceHomeDigest(strings.ToLower(filepath.Clean(home))) + ".json"
	if r.Format != ParentOriginRetirementFormat || r.Parent != parent.Fingerprint() || r.Home != maintenanceHomeDigest(home) || r.Directory != directory || ref.Parent != r.Parent || ref.Home != r.Home || ref.RootID != directory || ref.Format != "tenetora-windows-current-origin-reference-v1" || !ref.Confirmed || ref.Native == nil || ref.After.Path != name || ref.Before.Path != name || ref.Before.ParentID != ref.After.ParentID || ref.Before.FileID == ref.After.FileID || ref.Before.Mode != 0600 || ref.After.Mode != 0600 || ref.Before.NativeProfile != "" || ref.After.NativeProfile != "" {
		return safeio.ErrChanged
	}
	if err := errors.Join(parent.ValidatePublicationProof(ref.Before), parent.ValidatePublicationProof(ref.After)); err != nil {
		return err
	}
	original := *ref.Native
	if !validOriginNative(original) || !validOriginNative(ref.Lock) || original.Size == 0 || ref.Lock.Size != 0 || ref.Lock.SHA256 != maintenanceHomeDigest("") || ref.Lock.OriginalLinks != 1 || ref.Lock.OriginalChange != ref.Lock.Change {
		return safeio.ErrChanged
	}
	if original.Path != name || original.ID != ref.After.FileID || original.SHA256 != ref.After.SHA || original.NativeStep != 0 || original.Links < 2 || original.Links > 3 || original.OriginalLinks != original.Links || original.OriginalChange != original.Change || len(original.Parents) != 1 || original.Parents[0].ID != ref.After.ParentID || ref.Lock.Path != name+".lock" || ref.Lock.Links != 1 || ref.Lock.NativeStep != 0 || len(ref.Lock.Parents) != 1 || ref.Lock.Parents[0].ID != ref.After.ParentID {
		return safeio.ErrChanged
	}
	if len(r.Aliases) != 3 {
		return safeio.ErrChanged
	}
	expected := map[string]bool{ref.After.Anchor: true, ref.After.Temporary: true, ref.After.Path: true}
	present, disposed := uint32(0), uint32(0)
	for _, alias := range r.Aliases {
		if !expected[alias.Path] {
			return safeio.ErrChanged
		}
		delete(expected, alias.Path)
		if alias.Path != ref.After.Temporary && !alias.Present {
			return safeio.ErrChanged
		}
		if alias.Present {
			present++
			if alias.Disposed {
				disposed++
			}
		}
		if alias.Disposed && !r.Started {
			return safeio.ErrChanged
		}
		if r.Retired && !alias.Disposed {
			return safeio.ErrChanged
		}
	}
	if present != original.Links || r.Current.Links+disposed != original.Links || r.Current.NativeStep != disposed || r.Current.Change <= 0 || r.Current.Path != original.Path {
		return safeio.ErrChanged
	}
	if disposed == 0 && r.Current.Change != original.Change {
		return safeio.ErrChanged
	}
	original.Change, original.Links, original.NativeStep = r.Current.Change, r.Current.Links, r.Current.NativeStep
	if !reflect.DeepEqual(original, r.Current) || r.Retired && (!r.Started || r.Current.Links != 0) {
		return safeio.ErrChanged
	}
	return nil
}
