package governance

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const migrationJournalPath = "state/go-v1/governance-migrations.json"

var migrationDigestPattern = lazypattern.New(`^[0-9a-f]{64}$`)

// This distinguishes the CURRENT projection write from recovery of an earlier
// one. Its effective commit does not promise confirmed durability.
type migrationJournalCommittedError struct{ cause error }

func (e *migrationJournalCommittedError) Error() string { return e.cause.Error() }
func (e *migrationJournalCommittedError) Unwrap() error { return e.cause }

type migrationJournalEntry struct {
	RootSHA               string    `json:"root_sha256"`
	ProjectSHA            string    `json:"project_id_sha256,omitempty"`
	ID                    string    `json:"transaction_id"`
	PlanSHA               string    `json:"plan_sha256,omitempty"`
	RewriteSHA            string    `json:"rewrite_report_sha256,omitempty"`
	Status                string    `json:"status"`
	Phase                 string    `json:"phase"`
	Classification        string    `json:"classification"`
	SourceSHA             string    `json:"source_fingerprint,omitempty"`
	Backup                string    `json:"backup,omitempty"`
	Timestamp             time.Time `json:"observed_at"`
	AuthorizationEligible bool      `json:"authorization_eligible"`
}
type migrationJournal struct {
	Format                string                  `json:"format"`
	HomeSHA               string                  `json:"home_sha256"`
	Assurance             string                  `json:"assurance"`
	Entries               []migrationJournalEntry `json:"migrations"`
	AuthorizationEligible bool                    `json:"authorization_eligible"`
}

func completedMigrationEntry(ctx context.Context, store *safeio.Store, result *MigrationResult, now time.Time) (migrationJournalEntry, error) {
	id := result.TransactionID
	if id == "" {
		raw, err := store.ReadFile(Canonical+"/manifest.json", strictjson.MaxBytes)
		if err != nil {
			return migrationJournalEntry{}, err
		}
		manifest, err := ParseManifest(raw)
		if err != nil {
			return migrationJournalEntry{}, err
		}
		var metadata struct {
			ID string `json:"transaction_id"`
		}
		if json.Unmarshal(manifest.Fields["migration"], &metadata) != nil {
			return migrationJournalEntry{}, errors.New("migration metadata unavailable")
		}
		id = metadata.ID
	}
	if !initIDPattern.MatchString(id) {
		return migrationJournalEntry{}, errors.New("migration operation identity unavailable")
	}
	raw, err := store.ReadFile(initPlanPath(id), strictjson.MaxBytes)
	if err != nil {
		return migrationJournalEntry{}, err
	}
	var plan initTransaction
	if strictjson.Decode(raw, &plan) != nil || verifyInitPlan(plan, store) != nil || plan.ID != id {
		return migrationJournalEntry{}, errors.New("native migration plan unavailable")
	}
	planSHA := digest(raw)
	retained, err := history.ReadRetained(ctx, store)
	if err != nil {
		return migrationJournalEntry{}, err
	}
	applied, retired := false, false
	for _, event := range retained.Events {
		if event.Body.OwnerID != initOwner {
			continue
		}
		if event.Body.Kind == initResultKind {
			var value initEvent
			if strictjson.Decode(event.Body.Data, &value) == nil && value.ID == id && value.SHA == planSHA {
				applied = value.State == "applied"
			}
		}
		if event.Body.Kind == legacyRetirementKind {
			var value legacyRetirement
			if strictjson.Decode(event.Body.Data, &value) == nil && value.ID == id && value.PlanSHA == planSHA {
				retired = value.State == "retired"
			}
		}
	}
	if !applied {
		return migrationJournalEntry{}, errors.New("migration completion event unavailable")
	}
	var manifest Manifest
	found := false
	for _, op := range plan.Operations {
		if op.Path != Canonical+"/manifest.json" {
			continue
		}
		payload, err := store.ReadFile(initOperationAssetPath(plan, op, false), strictjson.MaxBytes)
		if err != nil || digest(payload) != op.AfterSHA {
			return migrationJournalEntry{}, errors.New("migration manifest asset unavailable")
		}
		manifest, err = ParseManifest(payload)
		if err != nil {
			return migrationJournalEntry{}, err
		}
		found = true
	}
	if !found || !slices.Contains([]string{"legacy-owned", "legacy-mixed", "legacy-ambiguous"}, manifest.MigrationClass) || manifest.MigrationClass == "legacy-owned" && !retired {
		return migrationJournalEntry{}, errors.New("legacy layout migration not terminal")
	}
	var metadata struct {
		ID string `json:"transaction_id"`
	}
	if json.Unmarshal(manifest.Fields["migration"], &metadata) != nil || metadata.ID != id {
		return migrationJournalEntry{}, errors.New("manifest migration identity differs from plan")
	}
	backup := "backups/go-governance-migrations/" + store.Fingerprint()[:20] + "/" + id
	if result.Backup != "" && result.Backup != backup {
		return migrationJournalEntry{}, errors.New("migration backup reference changed")
	}
	result.Backup, result.TransactionID = backup, id
	return migrationJournalEntry{RootSHA: store.Fingerprint(), ProjectSHA: digest([]byte(manifest.ProjectID)), ID: id, PlanSHA: planSHA, RewriteSHA: digest(jsonDocument(append([]MigrationRewrite{}, plan.MigrationReport...))), Status: "completed", Phase: "migrated", Classification: manifest.MigrationClass, SourceSHA: manifest.SourceFingerprint, Backup: backup, Timestamp: now.UTC()}, nil
}
func validJournalEntry(entry migrationJournalEntry) bool {
	if !migrationDigestPattern.MatchString(entry.RootSHA) || !initIDPattern.MatchString(entry.ID) || entry.Timestamp.IsZero() || entry.AuthorizationEligible || !slices.Contains([]string{"completed", "failed"}, entry.Status) || !slices.Contains([]string{"legacy-owned", "legacy-mixed", "legacy-ambiguous"}, entry.Classification) {
		return false
	}
	if entry.Status == "completed" && (!migrationDigestPattern.MatchString(entry.PlanSHA) || !migrationDigestPattern.MatchString(entry.ProjectSHA) || entry.Phase != "migrated") {
		return false
	}
	if !slices.Contains([]string{"migrated", "blocked", "review-required", "not-applied", "applying", "rolled-back", "recovery-required", "applied-private-cleanup-required"}, entry.Phase) {
		return false
	}
	for _, value := range []string{entry.SourceSHA, entry.PlanSHA, entry.ProjectSHA, entry.RewriteSHA} {
		if value != "" && !migrationDigestPattern.MatchString(value) {
			return false
		}
	}
	return entry.Backup == "" || entry.Backup == "backups/go-governance-migrations/"+entry.RootSHA[:20]+"/"+entry.ID
}
func appendMachineMigration(ctx context.Context, home *safeio.Store, entry migrationJournalEntry) error {
	if !validJournalEntry(entry) {
		return errors.New("invalid advisory migration journal entry")
	}
	lockCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	unlock, err := home.Lock(lockCtx, "state/go-v1/.governance-migrations.lock")
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := home.RecoverFixed(lockCtx, migrationJournalPath); err != nil {
		return err
	}
	raw, version, err := home.SelectInput(ctx, migrationJournalPath, strictjson.MaxBytes, safeio.InputPrivateState)
	exists := !nativeStateInputMissing(err)
	var mode fs.FileMode
	if err != nil && exists {
		return err
	}
	if exists {
		defer version.Close()
		facts, err := version.Facts()
		if err != nil {
			return err
		}
		mode = facts.Mode.Perm()
	}
	view := migrationJournal{Format: "tenetora-go-migration-journal-v1", HomeSHA: home.Fingerprint(), Assurance: "advisory-projection; never execution authority", Entries: []migrationJournalEntry{}}
	if exists {
		if strictjson.Decode(raw, &view) != nil || view.Format != "tenetora-go-migration-journal-v1" || view.HomeSHA != home.Fingerprint() || view.Assurance != "advisory-projection; never execution authority" || view.AuthorizationEligible || view.Entries == nil || len(view.Entries) > 100 {
			return errors.New("unknown or modified machine journal preserved")
		}
		for _, existing := range view.Entries {
			if !validJournalEntry(existing) {
				return errors.New("invalid previous journal entry preserved")
			}
			if existing.RootSHA == entry.RootSHA && existing.ID == entry.ID && existing.Status == entry.Status && existing.Phase == entry.Phase {
				return version.Check(ctx, home, migrationJournalPath)
			}
		}
	}
	view.Entries = append(view.Entries, entry)
	if len(view.Entries) > 100 {
		view.Entries = slices.Clone(view.Entries[len(view.Entries)-100:])
	}
	next := jsonDocument(view)
	if len(next) > strictjson.MaxBytes {
		return errors.New("machine journal exceeds byte bound")
	}
	if exists {
		if err := version.Check(ctx, home, migrationJournalPath); err != nil {
			return err
		}
		err = home.ReplaceInput(ctx, migrationJournalPath, digest(raw), mode, version, next, mode, strictjson.MaxBytes)
		err = selectedStateReplacementError(err)
	} else {
		err = home.PublishModeContext(ctx, migrationJournalPath, next, 0600)
	}
	if publication, ok := safeio.FixedOutcomeFromError(err); ok && publication.Committed {
		return &migrationJournalCommittedError{cause: err}
	}
	return err
}
func recordMachineMigration(ctx context.Context, root, home string, result *MigrationResult, operationErr error, now time.Time) error {
	store, err := openClassificationRoot(root)
	if err != nil {
		return err
	}
	defer store.Close()
	var entry migrationJournalEntry
	if operationErr == nil {
		// completedMigrationEntry may recover the original migration identity
		// from the authenticated manifest when this is a repeated current
		// request. Keep that recovered identity in the advisory journal while
		// preserving the current request's public result as a no-op.
		journalResult := *result
		entry, err = completedMigrationEntry(ctx, store, &journalResult, now)
		if err != nil {
			return err
		}
	} else {
		entry = migrationJournalEntry{RootSHA: store.Fingerprint(), ID: result.TransactionID, Status: "failed", Phase: result.Status, Classification: result.Classification.Status, SourceSHA: result.Classification.SourceFingerprint, Backup: result.Backup, Timestamp: now.UTC()}
	}
	// Source facts contain hashes and bounded relative references only. Never
	// copy error bodies, local paths or old Python journal text into this view.
	if strings.Contains(entry.Backup, "..") || !validJournalEntry(entry) {
		return errors.New("invalid migration observation")
	}
	homeStore, err := openMigrationBackupHome(ctx, home)
	if err != nil {
		return err
	}
	defer homeStore.Close()
	err = appendMachineMigration(ctx, homeStore, entry)
	var committed *migrationJournalCommittedError
	if errors.As(err, &committed) {
		result.JournalStatus = "recorded-warning"
	}
	return err
}

// A repeated apply may have no primary work after migration committed, while
// its advisory projection is still pending. Only original authenticated
// migration lineage enables that retry; a fresh canonical init is not one.
func completedMigrationProjection(ctx context.Context, root string, result *MigrationResult, now time.Time) (bool, error) {
	store, err := openClassificationRoot(root)
	if err != nil {
		return false, err
	}
	defer store.Close()
	raw, err := store.ReadFile(Canonical+"/manifest.json", strictjson.MaxBytes)
	if err != nil {
		return false, err
	}
	manifest, err := ParseManifest(raw)
	if err != nil {
		return false, err
	}
	if !slices.Contains([]string{"legacy-owned", "legacy-mixed", "legacy-ambiguous"}, manifest.MigrationClass) {
		return false, nil
	}
	// Projection is an advisory read used to decide whether a repeated
	// current request needs a journal entry. It may recover the historical
	// transaction identity internally, but must not copy that identity into
	// the caller's no-op result.
	journalResult := *result
	_, err = completedMigrationEntry(ctx, store, &journalResult, now)
	return err == nil, err
}
