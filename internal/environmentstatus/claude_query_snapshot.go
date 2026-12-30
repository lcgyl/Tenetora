package environmentstatus

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/claudeintegration"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type claudeQueryInput struct {
	path    string
	raw     []byte
	version *safeio.InputVersion
}

type claudeQueryOriginal struct {
	store   *safeio.Store
	root    *safeio.MetadataVersion
	plugins *safeio.MetadataVersion
	inputs  []claudeQueryInput
}

func claudeQueryMissing(err error) bool {
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	for _, strong := range []error{safeio.ErrChanged, safeio.ErrFixedPending, safeio.ErrFixedConflict, safeio.ErrFixedBusy, safeio.ErrFixedFinalizerRequired, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, strong) {
			return false
		}
	}
	_, fixed := safeio.FixedOutcomeFromError(err)
	return !fixed
}

func (s *claudeQueryOriginal) close() {
	for _, input := range s.inputs {
		if input.version != nil {
			input.version.Close()
		}
	}
	if s.root != nil {
		s.root.Close()
	}
	if s.plugins != nil {
		s.plugins.Close()
	}
	if s.store != nil {
		s.store.Close()
	}
}

func selectClaudeQueryOriginal(ctx context.Context, home string) (*claudeQueryOriginal, error) {
	store, err := safeio.Open(home)
	if err != nil {
		return nil, err
	}
	s := &claudeQueryOriginal{store: store}
	fail := func(err error) (*claudeQueryOriginal, error) { s.close(); return nil, err }
	s.root, err = store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return fail(err)
	}
	s.plugins, err = store.SelectMetadata(ctx, "plugins", safeio.MetadataObserve)
	if err != nil && !claudeQueryMissing(err) {
		return fail(err)
	}
	if s.plugins != nil {
		facts, err := s.plugins.Facts()
		if err != nil || facts.Kind != "directory" {
			return fail(errors.Join(safeio.ErrChanged, err))
		}
	}
	// SDK identities, approvals, credentials and the cache tree are not inputs
	// to this metadata query. Absolute paths in these raw documents stay intact.
	for _, path := range []string{"plugins/installed_plugins.json", "plugins/known_marketplaces.json", "settings.json", "settings.local.json"} {
		raw, version, err := store.SelectInput(ctx, path, 1024*1024, safeio.InputAuthored)
		if err != nil && !claudeQueryMissing(err) {
			return fail(err)
		}
		s.inputs = append(s.inputs, claudeQueryInput{path: path, raw: raw, version: version})
	}
	if err := s.check(ctx); err != nil {
		return fail(err)
	}
	return s, nil
}

func (s *claudeQueryOriginal) check(ctx context.Context) error {
	if err := s.root.CheckDirectory(ctx, s.store, "."); err != nil {
		return err
	}
	if s.plugins != nil {
		if err := s.plugins.CheckDirectory(ctx, s.store, "plugins"); err != nil {
			return err
		}
	} else {
		appeared, err := s.store.SelectMetadata(ctx, "plugins", safeio.MetadataObserve)
		if appeared != nil {
			appeared.Close()
		}
		if !claudeQueryMissing(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	for _, input := range s.inputs {
		if input.version != nil {
			if err := input.version.Check(ctx, s.store, input.path); err != nil {
				return err
			}
			continue
		}
		appeared, err := s.store.SelectMetadata(ctx, input.path, safeio.MetadataObserve)
		if appeared != nil {
			appeared.Close()
		}
		if !claudeQueryMissing(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return ctx.Err()
}

type claudeQueryTemp struct {
	releaseMu      sync.Mutex
	inputsClosed   bool
	inputsCloseErr error
	closed         bool
	closeErr       error
	cleanupDone    bool
	cleanupErr     error
	path           string
	store          *safeio.Store
	root           *os.Root
	lease          *safeio.PrivateTemp
	processes      *sdkQueryProcesses
	inputs         []claudeQueryInput
}

func newClaudeQueryTemp(ctx context.Context) (*claudeQueryTemp, error) {
	t, err := newMetadataQueryTemp(ctx, "tenetora-claude-metadata-")
	if err != nil {
		return nil, err
	}
	identity, err := claudeintegration.PrivateProfileIdentity()
	if err != nil {
		return nil, errors.Join(err, t.cleanup())
	}
	if err := t.lease.PrepareSandboxOutput(ctx, ".claude.json", identity, 0600); err != nil {
		return nil, &sdkQueryCleanupFailure{cause: errors.Join(err, t.cleanup()), scene: t.path}
	}
	t.processes.declaredOutputs = append(t.processes.declaredOutputs, ".claude.json")
	return t, nil
}
func newMetadataQueryTemp(ctx context.Context, prefix string) (_ *claudeQueryTemp, returned error) {
	lease, err := safeio.NewPrivateTemp(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if err := lease.OpenSandbox(ctx, "sdk-home"); err != nil {
		return nil, &sdkQueryCleanupFailure{cause: errors.Join(err, lease.Close()), scene: lease.Path()}
	}
	declaredOutputs := []string{}
	if strings.Contains(prefix, "codex") {
		if runtime.GOOS == "windows" {
			if err := lease.PrepareSDKWorkspace(ctx, "sdk-tmp"); err != nil {
				return nil, &sdkQueryCleanupFailure{cause: errors.Join(err, lease.Close()), scene: lease.Path()}
			}
		}
		mode := fs.FileMode(0644)
		if runtime.GOOS == "windows" {
			mode = 0600
		}
		if err := lease.PrepareSandboxOutput(ctx, "installation_id", nil, mode); err != nil {
			return nil, &sdkQueryCleanupFailure{cause: errors.Join(fmt.Errorf("Codex metadata prepared output installation_id (mode %#o): %w", mode, err), lease.Close()), scene: lease.Path()}
		}
		declaredOutputs = append(declaredOutputs, "installation_id")
		if runtime.GOOS == "windows" {
			if err := lease.PrepareSandboxOutput(ctx, ".tmp/plugins.sync.lock", nil, 0600); err != nil {
				return nil, &sdkQueryCleanupFailure{cause: errors.Join(err, lease.Close()), scene: lease.Path()}
			}
			declaredOutputs = append(declaredOutputs, ".tmp/plugins.sync.lock")
		}
	} else if strings.Contains(prefix, "zcode") {
		if err := lease.PrepareSandboxOutput(ctx, ".zcode/cli/.sdk-startup", nil, 0600); err != nil {
			return nil, &sdkQueryCleanupFailure{cause: errors.Join(err, lease.Close()), scene: lease.Path()}
		}
		declaredOutputs = append(declaredOutputs, ".zcode/cli/.sdk-startup")
	}
	t := &claudeQueryTemp{path: lease.SandboxPath(), store: lease.Store(), lease: lease, processes: &sdkQueryProcesses{lease: lease, declaredOutputs: declaredOutputs}}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, t.cleanup())
		}
	}()
	t.root, err = lease.OpenSandboxRoot(ctx)
	if err != nil {
		return nil, err
	}
	meta, err := t.store.SelectMetadata(ctx, ".", safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	id, idErr := safeio.DirectoryIdentity(t.root)
	if err != nil || idErr != nil || facts.NativeID != id {
		return nil, errors.Join(safeio.ErrChanged, err, idErr)
	}
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	return t, nil
}
func (t *claudeQueryTemp) closeInputs() error {
	if t == nil {
		return nil
	}
	t.releaseMu.Lock()
	defer t.releaseMu.Unlock()
	return t.closeInputsLocked()
}

func (t *claudeQueryTemp) closeInputsLocked() (returned error) {
	if t.inputsClosed {
		return t.inputsCloseErr
	}
	t.inputsClosed = true
	defer func() { t.inputsCloseErr = returned }()
	for _, input := range t.inputs {
		if input.version != nil {
			returned = errors.Join(returned, input.version.Close())
		}
	}
	t.inputs = nil
	if t.root != nil {
		returned = errors.Join(returned, t.root.Close())
		t.root = nil
	}
	return returned
}
func (t *claudeQueryTemp) close() error {
	if t == nil {
		return nil
	}
	t.releaseMu.Lock()
	defer t.releaseMu.Unlock()
	if t.cleanupDone {
		return t.cleanupErr
	}
	return t.closeLocked()
}

func (t *claudeQueryTemp) closeLocked() error {
	if t.closed {
		return t.closeErr
	}
	t.closed = true
	t.closeErr = errors.Join(t.closeInputsLocked(), t.lease.Close())
	return t.closeErr
}

func (t *claudeQueryTemp) check(ctx context.Context) error {
	if t == nil || t.lease == nil {
		return safeio.ErrChanged
	}
	return t.lease.Check(ctx)
}
func (t *claudeQueryTemp) copy(ctx context.Context, inputs []claudeQueryInput) error {
	for _, input := range inputs {
		if input.version == nil {
			t.inputs = append(t.inputs, claudeQueryInput{path: input.path})
			continue
		}
		if err := t.check(ctx); err != nil {
			return err
		}
		selected, err := t.lease.CopyInput(ctx, input.path, input.raw, 1024*1024)
		if err != nil {
			return err
		}
		t.inputs = append(t.inputs, claudeQueryInput{path: input.path, version: selected})
	}
	if err := t.lease.ProtectDirectories(ctx); err != nil {
		return err
	}
	return t.check(ctx)
}

// Only the copied principal documents describe the selected profile. SDK
// auxiliary data remains private and never becomes approval/ownership.

func (t *claudeQueryTemp) checkInputs(ctx context.Context) error {
	if len(t.inputs) != 4 {
		return safeio.ErrChanged
	}
	for _, input := range t.inputs {
		if input.version != nil {
			if err := input.version.Check(ctx, t.store, input.path); err != nil {
				return err
			}
			continue
		}
		appeared, err := t.store.SelectMetadata(ctx, input.path, safeio.MetadataObserve)
		if appeared != nil {
			appeared.Close()
		}
		if !claudeQueryMissing(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return t.check(ctx)
}

func (t *claudeQueryTemp) acceptDeclaredOutputs(ctx context.Context) error {
	if t == nil || t.lease == nil {
		return safeio.ErrChanged
	}
	for _, name := range []string{".claude.json", "installation_id", ".zcode/cli/.sdk-startup"} {
		raw, err := t.store.ReadFile(name, 1024*1024)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := t.lease.AcceptPreparedOutput(ctx, t.lease.SandboxRelative(name), raw); err != nil {
			return err
		}
	}
	return t.check(ctx)
}

func (t *claudeQueryTemp) cleanup() (returned error) {
	if t == nil {
		return nil
	}
	t.releaseMu.Lock()
	defer t.releaseMu.Unlock()
	if t.cleanupDone {
		return t.cleanupErr
	}
	defer func() {
		returned = errors.Join(returned, t.closeLocked())
		if returned != nil {
			returned = &sdkQueryCleanupFailure{cause: returned, scene: t.path}
		}
		t.cleanupDone = true
		t.cleanupErr = returned
	}()
	// Closing only resources preserves a scene. It cannot later authorize
	// cleanup by reacquiring the former path or forgetting a release failure.
	if t.closed {
		return safeio.ErrChanged
	}
	if !t.processes.closed() {
		return errors.New("SDK query writers are not confirmed closed; private scene retained")
	}
	if err := t.check(context.Background()); err != nil {
		return err
	}
	if err := t.closeInputsLocked(); err != nil {
		return err
	}
	// A metadata snapshot may contain up to 4096 selected cache files. After
	// writers are confirmed closed, its identity-checked cleanup needs a
	// bounded recovery window independent of the much shorter SDK shutdown.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return t.lease.CleanupSandbox(ctx)
}

// The SDK interprets only an unchanged metadata snapshot. It can initialize
// its own temporary identity, but that identity is neither copied from nor
// used as evidence of the selected user's authority or enablement.
func queryClaudeMetadataSnapshot(ctx context.Context, selectedOriginalHome string, options Options, selectedCommand string) (raw []byte, status string) {
	ctx = EnsureSDKQueryScope(ctx)
	if SDKQueryRecovery(ctx) != nil {
		return nil, QueryRecoveryRequired
	}
	if SDKEnvironmentValue(options.Environment, "TENETORA_NATIVE_PLUGINS") == "0" {
		return nil, "query-disabled"
	}
	if ctx.Err() != nil {
		return nil, "cancelled"
	}
	if executable(selectedCommand, options.Environment) == "" {
		return nil, "cli-unavailable"
	}
	home, err := installregistry.NormalizePath(selectedOriginalHome, options.Homes.UserHome)
	if err != nil {
		return nil, "state-unreadable"
	}
	original, err := selectClaudeQueryOriginal(ctx, home)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "cancelled"
		}
		return nil, "state-unreadable"
	}
	defer original.close()
	temporary, err := newClaudeQueryTemp(ctx)
	if err != nil {
		if sdkQueryRecovery(err) {
			rememberSDKQueryFailure(ctx, "", err)
			return nil, QueryRecoveryRequired
		}
		return nil, "query-unavailable"
	}
	defer func() {
		recoveryRequired := false
		if len(temporary.inputs) == 4 && temporary.checkInputs(context.Background()) != nil {
			raw, status = nil, "query-unavailable"
		}
		if err := temporary.cleanup(); err != nil {
			rememberSDKQueryFailure(ctx, temporary.path, err)
			recoveryRequired = true
			raw, status = nil, QueryRecoveryRequired
		}
		if err := original.check(ctx); err != nil {
			raw, status = nil, "state-unreadable"
		}
		if ctx.Err() != nil {
			raw, status = nil, "cancelled"
		}
		if recoveryRequired {
			raw, status = nil, QueryRecoveryRequired
		}
	}()
	if err := temporary.copy(ctx, original.inputs); err != nil {
		return nil, "query-unavailable"
	}
	if err := temporary.checkInputs(ctx); err != nil {
		return nil, "query-unavailable"
	}
	if err := original.check(ctx); err != nil {
		return nil, "state-unreadable"
	}
	query := options
	query.sdkProcesses = temporary.processes
	query.Environment = make(map[string]string, len(options.Environment)+4)
	for key, value := range options.Environment {
		query.Environment[key] = value
	}
	for _, key := range []string{"HOME", "USERPROFILE", "CLAUDE_CONFIG_DIR", "CLAUDE_HOME", "TMPDIR", "TMP", "TEMP", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"} {
		setSDKEnvironmentValue(query.Environment, key, temporary.path)
	}
	raw, status = probe(ctx, query, selectedCommand, "plugin", "list", "--json")
	if err := temporary.acceptDeclaredOutputs(ctx); err != nil {
		return nil, "query-unavailable"
	}
	if err := temporary.checkInputs(ctx); err != nil {
		return nil, "query-unavailable"
	}
	if err := original.check(ctx); err != nil {
		return nil, "state-unreadable"
	}
	return raw, status
}
