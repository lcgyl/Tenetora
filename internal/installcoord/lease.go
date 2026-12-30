package installcoord

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/lcgyl/tenetora/internal/safeio"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Lease excludes new machine coordinators for one qualified runtime domain.
// Applicable old producer target/unit/owner locks remain separately required.
// Its control store is the original existing runtime parent. V3 creates only
// an actual native lock file there; it never trusts a v2 directory or marker.
type Lease struct{ state *leaseState }

type leaseState struct {
	mu               sync.Mutex
	parent           *safeio.Store
	parentVersion    *safeio.MetadataVersion
	outer            *safeio.NativeLock
	runtimePath      string
	runtimeID        string
	ownerStore       *safeio.Store
	ownerLocks       map[string]*safeio.NativeLock
	prefix           string
	targets          map[*targetState]bool
	prepared         map[*targetState]*PreparedTarget
	controlNamespace []safeio.NamespaceDirectoryFacts
	businessRanges   []controlBusinessRange
	closed           bool
	closeErr         error
}

func (*Lease) String() string   { return "machine lease (sealed)" }
func (*Lease) GoString() string { return "machine lease (sealed)" }

// controlLockName accepts one raw native leaf. Extract a selected target's
// path at the call site; Base here would discard separators before validation.
func controlLockName(leaf string) (string, error) {
	if len(leaf) > 200 {
		return "", errors.New("runtime leaf exceeds the native control-name projection limit")
	}
	if err := safeio.ValidateComponent(leaf); err != nil {
		return "", err
	}
	// Keep the native name rather than hashing/folding it first. With fixed
	// noncombining ASCII boundaries, the same filesystem performs the same
	// case/Unicode name equivalence on the runtime and its sibling lock name.
	return ".tenetora-go-machine-v3-" + leaf + ".lock", nil
}

// Open retains the exact original captures and the already existing immediate
// canonical runtime parent. No target/control directory or parent is created.
// The coordinator journals exclusive private files under ControlPrefix and
// durably seals all Before inventory before calling Prepare or any writer.
func Open(ctx context.Context, primaryRuntime *Target, targets []*Target) (out *Lease, returned error) {
	return openLease(ctx, primaryRuntime, targets, true)
}

// OpenExisting is the read-before-recovery exclusion path. It never creates a
// machine lock for a request which has no existing machine operation.
func OpenExisting(ctx context.Context, primaryRuntime *Target, targets []*Target) (*Lease, error) {
	return openLease(ctx, primaryRuntime, targets, false)
}

func openLease(ctx context.Context, primaryRuntime *Target, targets []*Target, create bool) (out *Lease, returned error) {
	primary, err := primaryRuntime.Facts()
	if err != nil {
		return nil, err
	}
	lockName, err := controlLockName(filepath.Base(primary.Path))
	if err != nil {
		return nil, err
	}
	all := append([]*Target{primaryRuntime}, targets...)
	state := &leaseState{runtimePath: primary.Path, runtimeID: primary.TargetID, ownerLocks: map[string]*safeio.NativeLock{},
		targets: map[*targetState]bool{}, prepared: map[*targetState]*PreparedTarget{}}
	out = &Lease{state: state}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, out.Close())
			out = nil
		}
	}()
	entries := []targetEntry{}
	for _, target := range all {
		if target == nil || target.state == nil {
			return out, safeio.ErrChanged
		}
		if err := target.Check(ctx); err != nil {
			return out, err
		}
		if !state.targets[target.state] {
			facts, err := target.Facts()
			if err != nil {
				return out, err
			}
			entries = append(entries, targetEntry{facts: facts, key: targetKey(facts.Path)})
			original, namespace, err := target.controlNamespaceFacts(ctx)
			if err != nil {
				return out, err
			}
			state.businessRanges = append(state.businessRanges, controlBusinessRange{facts: original, namespace: namespace, original: target.state})
		}
		state.targets[target.state] = true
	}
	if err := checkTargetRelations(entries); err != nil {
		return out, err
	}
	parentPath := filepath.Dir(primary.Path)
	state.parent, err = safeio.Open(parentPath)
	if err != nil {
		return out, errors.New("machine control requires the existing immediate runtime parent")
	}
	state.parentVersion, err = state.parent.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return out, err
	}
	state.controlNamespace, err = state.parent.NamespaceFacts(ctx)
	if err != nil {
		return out, err
	}
	// This must run before LockNative can create its native file. An absent
	// business range starts at its first missing component, not only at Path.
	if err := state.qualifyControlPaths(ctx, []safeio.ControlPathPattern{{Prefix: lockName}, {Prefix: lockName + ".lineage"}}); err != nil {
		return out, err
	}
	// The native filename is resolved below the retained actual parent. Parent
	// aliases therefore address the same lock object without spelling a hash.
	if create {
		state.outer, err = state.parent.LockNative(ctx, lockName)
	} else {
		state.outer, err = state.parent.LockExistingNative(ctx, lockName)
	}
	if err != nil {
		return out, err
	}
	if err := state.outer.BindLineage(ctx, lockName+".lineage", create); err != nil {
		return out, err
	}
	parentFacts, err := state.parentVersion.Facts()
	if err != nil {
		return out, err
	}
	lockFacts, err := state.outer.Facts()
	if err != nil {
		return out, err
	}
	domain := sha256.Sum256([]byte(parentFacts.NativeID + "/" + lockFacts.NativeID))
	state.prefix = ".tenetora-go-machine-v3-" + hex.EncodeToString(domain[:]) + "."
	if err := checkOriginalTargets(ctx, all); err != nil {
		return out, err
	}
	if err := out.Check(ctx); err != nil {
		return out, err
	}
	return out, nil
}

// CheckControlPath qualifies one flat native control filename against the
// original captured business ranges before its producer performs any creation.
// It writes nothing and never replaces an original capture with a new one.
func (l *Lease) CheckControlPath(ctx context.Context, relativeName string) error {
	if l == nil || l.state == nil {
		return safeio.ErrChanged
	}
	s := l.state
	s.mu.Lock()
	err := s.checkLocked(ctx)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	// Target.Prepare checks its retained lease while holding the target. Do
	// not reverse that order by retaining the lease mutex across target reads.
	paths, err := safeio.PublicationControlPaths(relativeName)
	if err != nil {
		return err
	}
	if err := s.qualifyControlPaths(ctx, paths); err != nil {
		return err
	}
	return l.Check(ctx)
}

func (s *leaseState) qualifyControlPaths(ctx context.Context, paths []safeio.ControlPathPattern) error {
	if s.parent == nil || s.parentVersion == nil {
		return safeio.ErrChanged
	}
	for _, name := range paths {
		if name.HexDigits == 0 {
			if err := safeio.ValidateComponent(name.Prefix + name.Suffix); err != nil {
				return err
			}
		}
	}
	if err := s.parentVersion.CheckDirectory(ctx, s.parent, "."); err != nil {
		return err
	}
	control := s.controlNamespace
	if len(control) == 0 {
		return safeio.ErrChanged
	}
	conflict := errors.New("control file intersects an original business namespace")
	for _, original := range s.businessRanges {
		original.original.mu.Lock()
		closed := original.original.closed
		original.original.mu.Unlock()
		if closed {
			return safeio.ErrChanged
		}
		facts, business := original.facts, original.namespace
		rootID := facts.TargetID
		if !facts.Present {
			rootID = facts.AncestorID
		}
		// A present business root containing the control parent protects all
		// its descendants. An absent range protects the first missing branch.
		for n, parent := range control {
			if parent.NativeID != rootID {
				continue
			}
			if facts.Present {
				return conflict
			}
			if len(facts.Missing) == 0 {
				return safeio.ErrChanged
			}
			if n > 0 {
				if controlNamesMayAlias(control[n-1].Name, facts.Missing[0]) {
					return conflict
				}
			} else {
				for _, name := range paths {
					if controlPatternMayAlias(name, facts.Missing[0]) {
						return conflict
					}
				}
			}
		}
		// A control file also cannot occupy an existing directory on the
		// retained path to a business root or its missing-range ancestor.
		for n := 1; n < len(business); n++ {
			if business[n].NativeID == control[0].NativeID {
				for _, name := range paths {
					if controlPatternMayAlias(name, business[n-1].Name) {
						return conflict
					}
				}
			}
		}
	}
	return s.parentVersion.CheckDirectory(ctx, s.parent, ".")
}

type controlBusinessRange struct {
	facts     TargetFacts
	namespace []safeio.NamespaceDirectoryFacts
	original  *targetState
}

func (t *Target) controlNamespaceFacts(ctx context.Context) (TargetFacts, []safeio.NamespaceDirectoryFacts, error) {
	if t == nil || t.state == nil {
		return TargetFacts{}, nil, safeio.ErrChanged
	}
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.store == nil || s.metadata == nil {
		return TargetFacts{}, nil, safeio.ErrChanged
	}
	// Absence itself may have changed through this operation's prepared
	// continuation. Its original root/ancestor identity must still be live.
	if err := s.metadata.CheckDirectory(ctx, s.store, "."); err != nil {
		return TargetFacts{}, nil, err
	}
	namespace, err := s.store.NamespaceFacts(ctx)
	facts := s.facts
	facts.Missing = append([]string(nil), facts.Missing...)
	return facts, namespace, err
}

func controlNamesMayAlias(left, right string) bool {
	// This is deliberately conservative conflict qualification, not a native
	// locator or an equivalence certificate. It keeps native case/normalization
	// aliases and ignorable marks from opening a pre-creation namespace gap.
	return controlNameKey(left) == controlNameKey(right)
}

func controlNameKey(value string) string {
	value = strings.Map(unicode.ToUpper, norm.NFD.String(value))
	value = norm.NFD.String(cases.Fold().String(value))
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.IsMark(r) {
			return -1
		}
		return r
	}, value)
}

func controlPatternMayAlias(pattern safeio.ControlPathPattern, name string) bool {
	// A newly created long Windows name can acquire a generated DOS short
	// alias. Until that native per-volume mapping is qualified, a protected
	// short-form branch cannot be certified independent before creation.
	if runtime.GOOS == "windows" && possibleGeneratedShortName(name) {
		return true
	}
	if pattern.HexDigits == 0 {
		return controlNamesMayAlias(pattern.Prefix+pattern.Suffix, name)
	}
	key, prefix, suffix := controlNameKey(name), controlNameKey(pattern.Prefix), controlNameKey(pattern.Suffix)
	if !strings.HasPrefix(key, prefix) || !strings.HasSuffix(key, suffix) || len(key) != len(prefix)+pattern.HexDigits+len(suffix) {
		return false
	}
	for _, r := range key[len(prefix) : len(key)-len(suffix)] {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func possibleGeneratedShortName(name string) bool {
	parts := strings.Split(name, ".")
	if len(parts) > 2 || len([]rune(parts[0])) > 8 || len(parts) == 2 && len([]rune(parts[1])) > 3 {
		return false
	}
	tilde := strings.LastIndexByte(parts[0], '~')
	if tilde < 1 || tilde == len(parts[0])-1 {
		return false
	}
	for _, r := range parts[0][tilde+1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

type targetEntry struct {
	facts TargetFacts
	key   string
}

func targetKey(path string) string {
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	return filepath.Clean(path) + string(filepath.Separator)
}

func checkTargetRelations(entries []targetEntry) error {
	// No new count cap: original planner/registry/discovery policies remain.
	slices.SortFunc(entries, func(a, b targetEntry) int { return strings.Compare(a.key, b.key) })
	for n := 1; n < len(entries); n++ {
		left, right := entries[n-1], entries[n]
		if left.key == right.key && left.facts.Present && right.facts.Present && left.facts.TargetID == right.facts.TargetID {
			continue
		}
		if strings.HasPrefix(right.key, left.key) {
			return errors.New("machine target overlap requires a retained participant contract")
		}
	}
	return nil
}

func checkOriginalTargets(ctx context.Context, targets []*Target) error {
	for _, target := range targets {
		if err := target.Check(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (s *leaseState) checkLocked(ctx context.Context) error {
	if s == nil || s.closed || s.outer == nil || s.parentVersion == nil {
		return safeio.ErrChanged
	}
	if err := s.parentVersion.CheckDirectory(ctx, s.parent, "."); err != nil {
		return err
	}
	if err := s.outer.Check(ctx); err != nil {
		return err
	}
	for _, owner := range s.ownerLocks {
		if err := owner.Check(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (l *Lease) Check(ctx context.Context) error {
	if l == nil || l.state == nil {
		return safeio.ErrChanged
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLocked(ctx)
}

// Covers accepts only Open's original captures and their exact retained
// prepared continuations. It never substitutes a recaptured same-path object.
func (l *Lease) Covers(ctx context.Context, target *Target) error {
	if l == nil || l.state == nil || target == nil || target.state == nil {
		return safeio.ErrChanged
	}
	s := l.state
	s.mu.Lock()
	if !s.targets[target.state] {
		s.mu.Unlock()
		return errors.New("machine lease does not retain this original capture")
	}
	err := s.checkLocked(ctx)
	prepared := s.prepared[target.state]
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if prepared != nil {
		return prepared.Check(ctx)
	}
	return target.Check(ctx)
}

func (l *Lease) registerPrepared(target *Target, prepared *PreparedTarget) error {
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.targets[target.state] || s.prepared[target.state] != nil {
		return safeio.ErrChanged
	}
	s.prepared[target.state] = prepared
	return nil
}

// ControlPrefix is the V3 relative native filename prefix. Root journals only
// private exclusive files in the borrowed already retained parent store. It
// never treats that whole parent as an owned/recursive control directory.
func (l *Lease) ControlPrefix() string {
	if l == nil || l.state == nil {
		return ""
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ""
	}
	return s.prefix
}

// ControlStore is borrowed. The caller must not close it, recurse over it or
// adopt unrelated files. Every journal boundary checks this lease.
func (l *Lease) ControlStore() *safeio.Store {
	if l == nil || l.state == nil {
		return nil
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	return s.parent
}

func (l *Lease) Close() (returned error) {
	return l.closeMode(true)
}

// CloseForRemoval releases the lease after an authorized operation has
// removed its captured runtime target. The lock lineage and parent resources
// are still closed, while the ordinary target identity check is intentionally
// skipped because the target no longer exists by contract.
func (l *Lease) CloseForRemoval() (returned error) {
	return l.closeMode(false)
}

func (l *Lease) closeMode(checkTarget bool) (returned error) {
	if l == nil || l.state == nil {
		return nil
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	if checkTarget && s.outer != nil && s.parentVersion != nil {
		returned = s.checkLocked(context.Background())
	}
	s.closed = true
	for _, owner := range s.ownerLocks {
		if checkTarget {
			returned = errors.Join(returned, owner.Close())
		} else {
			returned = errors.Join(returned, owner.CloseForRemoval())
		}
	}
	if s.ownerStore != nil {
		returned = errors.Join(returned, s.ownerStore.Close())
	}
	if s.outer != nil {
		if checkTarget {
			returned = errors.Join(returned, s.outer.Close())
		} else {
			returned = errors.Join(returned, s.outer.CloseForRemoval())
		}
	}
	if s.parentVersion != nil {
		returned = errors.Join(returned, s.parentVersion.Close())
	}
	if s.parent != nil {
		returned = errors.Join(returned, s.parent.Close())
	}
	s.closeErr = returned
	return returned
}
