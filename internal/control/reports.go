package control

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"sort"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const reportDirectory = ".tenetora/.cache/go-v1/subagents"
const reportLimit = 20
const reportRetention = 7 * 24 * time.Hour

func activeReportPath(id, sha string) string { return reportDirectory + "/" + id + "-" + sha + ".md" }
func archivedReportPath(id, sha string) string {
	return reportDirectory + "/archive/" + id + "-" + sha + ".md"
}

// OwnedReport retains owner and path authority after the dispatch window
// advances. Dispatch.Report is a checked projection of this same record.
type OwnedReport struct {
	DispatchID           string              `json:"dispatch_id"`
	Identity             Identity            `json:"identity"`
	GoalSHA256           string              `json:"goal_sha256"`
	CreatedAt            time.Time           `json:"created_at"`
	Report               Report              `json:"report"`
	SourceCleanupPending bool                `json:"source_cleanup_pending"`
	RemovalPending       bool                `json:"removal_pending"`
	Removal              safeio.RemovalProof `json:"removal"`
	ArchiveRequestedAt   time.Time           `json:"archive_requested_at"`
	ArchiveRequestedBy   Identity            `json:"archive_requested_by"`
}

func decodeReport(raw []byte, value *Report) error {
	return strictjson.DecodeFields(raw, value, "path", "sha256", "archived_at", "expired_at")
}
func decodeOwnedReport(raw []byte) (OwnedReport, error) {
	return decodeOwnedReportVersion(raw, false)
}
func decodeOwnedReportVersion(raw []byte, legacy bool) (OwnedReport, error) {
	var value OwnedReport
	required := []string{"dispatch_id", "identity", "goal_sha256", "created_at", "report", "source_cleanup_pending", "removal_pending", "removal"}
	if !legacy {
		required = append(required, "archive_requested_at", "archive_requested_by")
	}
	if err := strictjson.DecodeFields(raw, &value, required...); err != nil {
		return value, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	if !legacy {
		if err := strictjson.DecodeFields(fields["archive_requested_by"], &value.ArchiveRequestedBy, "session_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool"); err != nil {
			return value, err
		}
	}
	if err := strictjson.DecodeFields(fields["identity"], &value.Identity, "session_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool"); err != nil {
		return value, err
	}
	if err := decodeReport(fields["report"], &value.Report); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["removal"], &value.Removal, "private_path", "directory_id", "original", "sha256", "max_bytes"); err != nil {
		return value, err
	}
	return value, validateOwnedReport(value)
}

func validateReport(value Report, id string) error {
	if value.Path == "" {
		if value != (Report{}) {
			return errors.New("partial empty report metadata")
		}
		return nil
	}
	if !digestPattern.MatchString(value.SHA256) {
		return errors.New("invalid report content identity")
	}
	if value.ArchivedAt.IsZero() {
		if value.Path != activeReportPath(id, value.SHA256) || !value.ExpiredAt.IsZero() {
			return errors.New("invalid active report path/lifecycle")
		}
	} else if value.Path != archivedReportPath(id, value.SHA256) || (!value.ExpiredAt.IsZero() && value.ExpiredAt.Before(value.ArchivedAt.Add(reportRetention))) {
		return errors.New("invalid archived/expired report path or retention")
	}
	return nil
}

func validateOwnedReport(value OwnedReport) error {
	if !dispatchIDPattern.MatchString(value.DispatchID) || !validIdentity(value.Identity, true) || value.CreatedAt.IsZero() || value.Report.Path == "" || validateReport(value.Report, value.DispatchID) != nil || (value.GoalSHA256 != "" && !digestPattern.MatchString(value.GoalSHA256)) {
		return errors.New("invalid owned report binding")
	}
	if !value.Report.ArchivedAt.IsZero() && value.Report.ArchivedAt.Before(value.CreatedAt) {
		return errors.New("report archive clock precedes creation")
	}
	if value.ArchiveRequestedAt.IsZero() {
		if value.ArchiveRequestedBy != (Identity{}) {
			return errors.New("report requester has no archive request")
		}
	} else if value.ArchiveRequestedAt.Before(value.CreatedAt) || !validIdentity(value.ArchiveRequestedBy, true) || !reportRequestContext(value.Identity, value.ArchiveRequestedBy) {
		return errors.New("archive request is not bound to the report owner or continuity")
	}
	if value.SourceCleanupPending && (value.Report.ArchivedAt.IsZero() || !value.Report.ExpiredAt.IsZero()) {
		return errors.New("invalid source cleanup lifecycle")
	}
	if value.RemovalPending && (value.Report.ExpiredAt.IsZero() || value.SourceCleanupPending) {
		return errors.New("invalid report expiration lifecycle")
	}
	if value.Removal != (safeio.RemovalProof{}) {
		target := value.Report.Path
		if value.SourceCleanupPending {
			target = activeReportPath(value.DispatchID, value.Report.SHA256)
		} else if !value.RemovalPending {
			return errors.New("removal proof has no committed report action")
		}
		if safeio.ValidateRemovalProof(value.Removal) != nil || value.Removal.Original != target || value.Removal.SHA256 != value.Report.SHA256 || value.Removal.MaxBytes != 64*1024 {
			return errors.New("removal proof differs from report owner authorization")
		}
	}
	return nil
}

func reportIndex(record Record, id string) int {
	for i, value := range record.Reports {
		if value.DispatchID == id {
			return i
		}
	}
	return -1
}
func validateReports(record Record) error {
	if record.Reports == nil || len(record.Reports) > 256 {
		return errors.New("invalid bounded owned report registry")
	}
	seen := map[string]bool{}
	for _, value := range record.Reports {
		if err := validateOwnedReport(value); err != nil {
			return err
		}
		if seen[value.DispatchID] || value.CreatedAt.After(record.UpdatedAt) || value.Report.ArchivedAt.After(record.UpdatedAt) || value.Report.ExpiredAt.After(record.UpdatedAt) || value.ArchiveRequestedAt.After(record.UpdatedAt) {
			return errors.New("duplicate or future owned report")
		}
		seen[value.DispatchID] = true
		if index := dispatchIndex(record, value.DispatchID); index >= 0 {
			dispatch := record.Dispatches[index]
			if dispatch.Identity != value.Identity || dispatch.GoalSHA256 != value.GoalSHA256 || dispatch.CompletedAt != value.CreatedAt || dispatch.Report != value.Report {
				return errors.New("dispatch report differs from its authoritative owned report")
			}
		}
	}
	for _, dispatch := range record.Dispatches {
		if dispatch.Report.Path != "" && !seen[dispatch.ID] {
			return errors.New("dispatch report has no owner registry entry")
		}
	}
	return nil
}

func registerReport(record *Record, value Dispatch) error {
	if value.Report.Path == "" {
		return nil
	}
	entry := OwnedReport{DispatchID: value.ID, Identity: value.Identity, GoalSHA256: value.GoalSHA256, CreatedAt: value.CompletedAt, Report: value.Report}
	if value.GoalSHA256 != "" && (terminal(record.Loop.Status) || value.GoalSHA256 != bytesDigest([]byte(record.Loop.Goal)) || !exactReviewActor(value.Identity, record.Loop.Identity)) {
		entry.ArchiveRequestedAt = value.CompletedAt
		entry.ArchiveRequestedBy = value.Identity
		if validIdentity(record.Loop.Identity, true) && reportRequestContext(value.Identity, record.Loop.Identity) {
			entry.ArchiveRequestedBy = record.Loop.Identity
		}
	}
	if err := validateOwnedReport(entry); err != nil {
		return err
	}
	if index := reportIndex(*record, value.ID); index >= 0 {
		if string(mustJSON(record.Reports[index])) != string(mustJSON(entry)) {
			return errors.New("owned report already has different metadata")
		}
		return nil
	}
	for len(record.Reports) >= 256 {
		index := -1
		for i, old := range record.Reports {
			if reportMaintenanceOwner(old, value.Identity) && !old.Report.ExpiredAt.IsZero() && !old.RemovalPending && !old.SourceCleanupPending && old.Removal == (safeio.RemovalProof{}) && dispatchIndex(*record, old.DispatchID) < 0 {
				index = i
				break
			}
		}
		if index < 0 {
			return errors.New("owned report registry is full; maintain the matching owner's expired reports")
		}
		record.Reports = append(record.Reports[:index], record.Reports[index+1:]...)
	}
	record.Reports = append(record.Reports, entry)
	return nil
}

type ReportAction struct {
	DispatchID string `json:"dispatch_id"`
	Kind       string `json:"kind"`
	Path       string `json:"path"`
}
type ReportPreserved struct {
	DispatchID string `json:"dispatch_id"`
	Reason     string `json:"reason"`
}
type ReportMaintenance struct {
	Status        string            `json:"status"`
	Revision      uint64            `json:"revision"`
	Actions       []ReportAction    `json:"actions"`
	Preserved     []ReportPreserved `json:"preserved"`
	Limit         int               `json:"active_limit"`
	RetentionDays int               `json:"retention_days_after_archive"`
}
type ReportOptions struct {
	Apply             bool
	ArchiveGoalSHA256 string
}

func planReports(record Record, actor Identity, options ReportOptions, now time.Time) []ReportAction {
	result := []ReportAction{}
	active := []OwnedReport{}
	for _, entry := range record.Reports {
		if !reportMaintenanceOwner(entry, actor) {
			continue
		}
		if entry.SourceCleanupPending || entry.RemovalPending {
			target := entry.Report.Path
			if entry.SourceCleanupPending {
				target = activeReportPath(entry.DispatchID, entry.Report.SHA256)
			}
			result = append(result, ReportAction{entry.DispatchID, "resume-removal", target})
			continue
		}
		if entry.Report.ArchivedAt.IsZero() {
			active = append(active, entry)
		} else if entry.Report.ExpiredAt.IsZero() && !now.Before(entry.Report.ArchivedAt.Add(reportRetention)) {
			result = append(result, ReportAction{entry.DispatchID, "expire", entry.Report.Path})
		}
	}
	sort.SliceStable(active, func(i, j int) bool { return active[i].CreatedAt.Before(active[j].CreatedAt) })
	remaining := len(active)
	for _, entry := range active {
		if remaining > reportLimit || !entry.ArchiveRequestedAt.IsZero() || (options.ArchiveGoalSHA256 != "" && entry.GoalSHA256 == options.ArchiveGoalSHA256) {
			result = append(result, ReportAction{entry.DispatchID, "archive", entry.Report.Path})
			remaining--
		}
	}
	return result
}

func reportSameOwner(stored, actor Identity) bool {
	return validIdentity(actor, true) && stored.SessionID == actor.SessionID && stored.OwnerID == actor.OwnerID && (continuity(stored) == "" || continuity(actor) == "" || continuity(stored) == continuity(actor))
}
func reportRequestContext(owner, requester Identity) bool {
	return reportSameOwner(owner, requester) || MatchKind(owner, requester) == "conversation-continuity"
}
func reportMaintenanceOwner(entry OwnedReport, actor Identity) bool {
	return reportSameOwner(entry.Identity, actor) || (!entry.ArchiveRequestedAt.IsZero() && exactReviewActor(entry.ArchiveRequestedBy, actor))
}

// A loop transition grants maintenance only for the previous owned context.
// Requests survive a crash after the primary control commit and retain the
// original report owner; unrelated terminal-loop takeover grants no access.
func requestLoopReportArchives(record *Record, previous Loop, actor Identity, now time.Time) {
	if !validIdentity(previous.Identity, true) || MatchKind(previous.Identity, actor) == "" {
		return
	}
	goal := bytesDigest([]byte(previous.Goal))
	for i, entry := range record.Reports {
		transfer := !entry.ArchiveRequestedAt.IsZero() && reportSameOwner(entry.ArchiveRequestedBy, previous.Identity)
		newRequest := previous.Goal != "" && entry.GoalSHA256 == goal && reportSameOwner(entry.Identity, previous.Identity)
		if !transfer && !newRequest {
			continue
		}
		if !reportRequestContext(entry.Identity, actor) {
			continue
		}
		if entry.ArchiveRequestedAt.IsZero() {
			entry.ArchiveRequestedAt = now
		}
		entry.ArchiveRequestedBy = actor
		record.Reports[i] = entry
	}
}

type reportTransaction struct {
	store     *safeio.Store
	record    Record
	previous  string
	actor     Identity
	now       time.Time
	afterStep func(string) error
}

func (tx *reportTransaction) step(name string) error {
	if tx.afterStep != nil {
		return tx.afterStep(name)
	}
	return nil
}
func (tx *reportTransaction) publish(ctx context.Context, entry OwnedReport) error {
	index := reportIndex(tx.record, entry.DispatchID)
	if index < 0 {
		return errors.New("owned report disappeared before maintenance")
	}
	tx.record.Reports[index] = entry
	dispatches := []Dispatch{}
	if i := dispatchIndex(tx.record, entry.DispatchID); i >= 0 {
		tx.record.Dispatches[i].Report = entry.Report
		dispatches = append(dispatches, tx.record.Dispatches[i])
	}
	var published string
	// Independent owners can sample their clocks before acquiring the shared
	// control lock in the opposite order. Preserve report lifecycle times while
	// serializing publication at the current committed control clock.
	committedAt := tx.now
	if tx.record.UpdatedAt.After(committedAt) {
		committedAt = tx.record.UpdatedAt
	}
	record, err := commitControl(ctx, tx.store, tx.record, tx.previous, tx.actor, "report-maintenance", committedAt, func() error { return tx.step("candidate-appended") }, dispatches, []OwnedReport{entry}, &published)
	if err != nil {
		if controlCommitted(err) {
			tx.record = record
			tx.previous = published
		}
		return err
	}
	tx.record = record
	tx.previous = published
	return tx.step("control-committed")
}

func (tx *reportTransaction) removePending(ctx context.Context, id string) error {
	entry := tx.record.Reports[reportIndex(tx.record, id)]
	if !entry.SourceCleanupPending && !entry.RemovalPending {
		return nil
	}
	target := entry.Report.Path
	if entry.SourceCleanupPending {
		target = activeReportPath(id, entry.Report.SHA256)
	}
	guard := func() error {
		if !entry.SourceCleanupPending {
			return nil
		}
		return tx.verifyArchive(entry)
	}
	if entry.Removal != (safeio.RemovalProof{}) {
		if err := tx.store.RecoverRemovalProof(ctx, entry.Removal, guard); err != nil {
			return err
		}
		entry.Removal = safeio.RemovalProof{}
		if err := tx.publish(ctx, entry); err != nil {
			return err
		}
	}
	if err := guard(); err != nil {
		return err
	}
	raw, err := tx.store.ReadFile(target, 64*1024)
	if err == nil {
		if bytesDigest(raw) != entry.Report.SHA256 {
			return safeio.ErrChanged
		}
		err = tx.store.RemoveWithProof(ctx, target, entry.Report.SHA256, 64*1024, func(proof safeio.RemovalProof) error {
			entry.Removal = proof
			if err := tx.publish(ctx, entry); err != nil {
				return err
			}
			if err := tx.step("removal-authorized"); err != nil {
				return err
			}
			return guard()
		}, func() error {
			if err := tx.step("source-captured"); err != nil {
				return err
			}
			return guard()
		})
		if err != nil {
			return err
		}
		if err := tx.step("file-removed"); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := tx.store.EntryKind(target); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return err
		}
		return safeio.ErrChanged
	}
	entry.SourceCleanupPending = false
	entry.RemovalPending = false
	entry.Removal = safeio.RemovalProof{}
	return tx.publish(ctx, entry)
}

func (tx *reportTransaction) verifyArchive(entry OwnedReport) error {
	if entry.Report.ArchivedAt.IsZero() || !entry.Report.ExpiredAt.IsZero() {
		return errors.New("valid archive is required before discarding the source")
	}
	raw, err := tx.store.ReadFile(entry.Report.Path, 64*1024)
	if err != nil || bytesDigest(raw) != entry.Report.SHA256 {
		return errors.New("archive copy is missing or changed; original source is preserved")
	}
	return nil
}

func (tx *reportTransaction) archive(ctx context.Context, id string) error {
	entry := tx.record.Reports[reportIndex(tx.record, id)]
	if !entry.Report.ArchivedAt.IsZero() {
		return tx.removePending(ctx, id)
	}
	raw, err := tx.store.ReadFile(entry.Report.Path, 64*1024)
	if err != nil {
		return err
	}
	if bytesDigest(raw) != entry.Report.SHA256 {
		return safeio.ErrChanged
	}
	target := archivedReportPath(id, entry.Report.SHA256)
	if existing, err := tx.store.ReadFile(target, 64*1024); err == nil {
		if bytesDigest(existing) != entry.Report.SHA256 {
			return safeio.ErrChanged
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := tx.store.PublishNew(target, raw); err != nil {
			return err
		}
	} else {
		return err
	}
	if err := tx.step("archive-published"); err != nil {
		return err
	}
	entry.Report.Path = target
	entry.Report.ArchivedAt = tx.now
	entry.SourceCleanupPending = true
	if err := tx.verifyArchive(entry); err != nil {
		return err
	}
	if err := tx.publish(ctx, entry); err != nil {
		return err
	}
	return tx.removePending(ctx, id)
}

func (tx *reportTransaction) expire(ctx context.Context, id string) error {
	entry := tx.record.Reports[reportIndex(tx.record, id)]
	if entry.Report.ArchivedAt.IsZero() || tx.now.Before(entry.Report.ArchivedAt.Add(reportRetention)) {
		return errors.New("report retention has not elapsed")
	}
	if raw, err := tx.store.ReadFile(entry.Report.Path, 64*1024); err == nil {
		if bytesDigest(raw) != entry.Report.SHA256 {
			return safeio.ErrChanged
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	entry.Report.ExpiredAt = tx.now
	entry.RemovalPending = true
	if err := tx.publish(ctx, entry); err != nil {
		return err
	}
	return tx.removePending(ctx, id)
}

func MaintainReports(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, options ReportOptions, now time.Time) (ReportMaintenance, error) {
	return maintainReports(ctx, store, actor, expected, options, now, nil)
}
func maintainReports(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, options ReportOptions, now time.Time, afterStep func(string) error) (ReportMaintenance, error) {
	result := ReportMaintenance{Status: "planned", Actions: []ReportAction{}, Preserved: []ReportPreserved{}, Limit: reportLimit, RetentionDays: 7}
	if !validIdentity(actor, true) || now.IsZero() || (options.ArchiveGoalSHA256 != "" && !digestPattern.MatchString(options.ArchiveGoalSHA256)) {
		return result, errors.New("report maintenance requires a valid owner, clock and bounded goal selection")
	}
	if options.Apply {
		if err := requireControlProject(store); err != nil {
			return result, err
		}
		release, err := lockControlMutation(ctx, store)
		if err != nil {
			return result, err
		}
		defer release()
	}
	var previous string
	var record Record
	var err error
	if options.Apply {
		record, err = loadWithDigest(ctx, store, &previous)
	} else {
		record, err = loadControlQuery(ctx, store, &previous, nil)
	}
	if err != nil {
		return result, err
	}
	if expected != 0 && expected != record.Revision {
		return result, errors.New("control revision changed")
	}
	// A later unrelated control commit does not invalidate this sampled
	// request. Preserve each report's business clock: a delayed sample cannot
	// precede its creation, first request or committed archive/expiration.
	for _, entry := range record.Reports {
		if reportMaintenanceOwner(entry, actor) && (now.Before(entry.CreatedAt) || now.Before(entry.ArchiveRequestedAt) || now.Before(entry.Report.ArchivedAt) || now.Before(entry.Report.ExpiredAt)) {
			return result, errors.New("report maintenance clock moved backwards")
		}
	}
	result.Revision = record.Revision
	result.Actions = planReports(record, actor, options, now)
	if !options.Apply {
		return result, nil
	}
	tx := reportTransaction{store: store, record: record, previous: previous, actor: actor, now: now, afterStep: afterStep}
	for _, action := range result.Actions {
		var err error
		switch action.Kind {
		case "archive":
			err = tx.archive(ctx, action.DispatchID)
		case "expire":
			err = tx.expire(ctx, action.DispatchID)
		case "resume-removal":
			err = tx.removePending(ctx, action.DispatchID)
		}
		if err != nil {
			result.Preserved = append(result.Preserved, ReportPreserved{action.DispatchID, err.Error()})
			if controlCommitted(err) {
				result.Revision = tx.record.Revision
				result.Status = "partial"
				return result, err
			}
		}
		// A failed control publication may follow external mutation. Never use
		// an uncommitted in-memory projection as the next operation's authority.
		current, currentErr := loadWithDigest(ctx, store, &tx.previous)
		if currentErr != nil {
			result.Revision = tx.record.Revision
			result.Status = "partial"
			return result, currentErr
		}
		tx.record = current
	}
	result.Revision = tx.record.Revision
	result.Status = "complete"
	if len(result.Preserved) != 0 {
		result.Status = "partial"
	}
	return result, nil
}
