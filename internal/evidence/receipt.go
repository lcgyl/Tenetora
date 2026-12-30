// Package evidence defines new Go execution receipts. Integrity validation is
// not a completion claim: alignment, history and current source binding must
// also be checked by the consuming guard before authorization.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/runlog"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Format = "tenetora-go-execution-v3"

var (
	ErrLegacy       = errors.New("legacy Python evidence is not trusted; reinstall and verify with Go")
	digestPattern   = lazypattern.New(`^[0-9a-f]{64}$`)
	identityPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:@+/-]{3,127}$`)
	runPattern      = lazypattern.New(`^vrg-[0-9a-f]{32}$`)
)

// Body is a new protocol; no Python serialization or claim IDs are reused.
type Body struct {
	Version                int         `json:"version"`
	RunID                  string      `json:"run_id"`
	RootFingerprint        string      `json:"root_fingerprint"`
	OwnerID                string      `json:"owner_id"`
	CommandSHA256          string      `json:"command_sha256"`
	SourceFingerprint      string      `json:"source_fingerprint"`
	SourceAfterFingerprint string      `json:"source_after_fingerprint"`
	SourceSnapshotSHA256   string      `json:"source_snapshot_sha256"`
	StartedAt              time.Time   `json:"started_at"`
	FinishedAt             time.Time   `json:"finished_at"`
	ExpiresAt              time.Time   `json:"expires_at"`
	ExitCode               int         `json:"exit_code"`
	TimedOut               bool        `json:"timed_out"`
	StartupError           bool        `json:"startup_error"`
	ProcessTreeClean       bool        `json:"process_tree_clean"`
	Status                 string      `json:"status"`
	Logs                   runlog.Pair `json:"logs"`
}

type envelope struct {
	Format  string          `json:"format"`
	Receipt json.RawMessage `json:"receipt"`
	SHA256  string          `json:"sha256"`
}

// Context is supplied from the current trusted root/identity/source, never
// taken from the same receipt being validated.
type Context struct {
	RootFingerprint   string
	OwnerID           string
	SourceFingerprint string
	Now               time.Time
}

func validBody(body Body) error {
	if body.Version != 3 || !runPattern.MatchString(body.RunID) || !identityPattern.MatchString(body.OwnerID) ||
		!digestPattern.MatchString(body.RootFingerprint) || !digestPattern.MatchString(body.SourceFingerprint) ||
		!digestPattern.MatchString(body.SourceAfterFingerprint) || !digestPattern.MatchString(body.CommandSHA256) || !digestPattern.MatchString(body.SourceSnapshotSHA256) {
		return errors.New("invalid Go receipt identity or version")
	}
	if err := runlog.ValidateMetadata(body.RunID, body.Logs); err != nil {
		return err
	}
	if body.StartedAt.IsZero() || body.FinishedAt.Before(body.StartedAt) ||
		!body.ExpiresAt.After(body.FinishedAt) || body.ExpiresAt.Sub(body.FinishedAt) > 30*24*time.Hour {
		return errors.New("invalid Go receipt execution interval")
	}
	passed := body.ExitCode == 0 && !body.TimedOut && !body.StartupError && body.ProcessTreeClean && body.SourceFingerprint == body.SourceAfterFingerprint
	if body.Status != "failed" && body.Status != "passed" || (body.Status == "passed") != passed {
		return errors.New("Go receipt result contradicts observed process status")
	}
	return nil
}

// CommandDigest binds structured argv without persisting credentials that may
// occur in command arguments. There is no implicit shell or whitespace split.
func CommandDigest(argv []string) (string, error) {
	if len(argv) == 0 || len(argv) > 1024 || argv[0] == "" {
		return "", errors.New("invalid verification argv")
	}
	for _, arg := range argv {
		if len(arg) > 128*1024 || !utf8.ValidString(arg) || strings.IndexByte(arg, 0) >= 0 {
			return "", errors.New("invalid verification argument")
		}
	}
	raw, err := json.Marshal(argv)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Encode seals a receipt produced by an observed executor. It does not run the
// check or certify that the provided facts were observed; the executor owns
// that boundary. No public command accepts a user declaration as observation.
func Encode(body Body) ([]byte, error) {
	if err := validBody(body); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return json.Marshal(envelope{Format: Format, Receipt: raw, SHA256: hex.EncodeToString(sum[:])})
}

// Decode validates wire integrity only. It is not evidence authorization; the
// consumer must also validate the source sidecar, current context and journal.
func Decode(raw []byte) (Body, error) {
	var value envelope
	var header map[string]json.RawMessage
	if err := strictjson.Decode(raw, &header); err != nil {
		return Body{}, err
	}
	if _, exists := header["format"]; !exists {
		return Body{}, ErrLegacy
	}
	if err := strictjson.DecodeFields(raw, &value, "format", "receipt", "sha256"); err != nil {
		return Body{}, err
	}
	if value.Format != Format {
		return Body{}, errors.New("unsupported Go receipt format")
	}
	if !digestPattern.MatchString(value.SHA256) {
		return Body{}, errors.New("invalid Go receipt digest")
	}
	sum := sha256.Sum256(value.Receipt)
	if hex.EncodeToString(sum[:]) != value.SHA256 {
		return Body{}, errors.New("Go receipt bytes changed")
	}
	var body Body
	if err := strictjson.DecodeFields(value.Receipt, &body, "version", "run_id", "root_fingerprint", "owner_id", "command_sha256",
		"source_fingerprint", "source_after_fingerprint", "source_snapshot_sha256", "started_at", "finished_at", "expires_at", "exit_code", "timed_out", "startup_error", "process_tree_clean", "status", "logs"); err != nil {
		return Body{}, err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(value.Receipt, &fields); err != nil {
		return Body{}, err
	}
	logs, err := runlog.DecodePair(fields["logs"])
	if err != nil {
		return Body{}, err
	}
	body.Logs = logs
	if err := validBody(body); err != nil {
		return Body{}, err
	}
	return body, nil
}

func Validate(raw []byte, expected Context) (Body, error) {
	body, err := Decode(raw)
	if err != nil {
		return Body{}, err
	}
	if body.RootFingerprint != expected.RootFingerprint || body.OwnerID != expected.OwnerID || body.SourceFingerprint != expected.SourceFingerprint {
		return Body{}, errors.New("Go receipt belongs to another root, owner or source")
	}
	if expected.Now.IsZero() || !expected.Now.Before(body.ExpiresAt) || body.FinishedAt.After(expected.Now) {
		return Body{}, errors.New("Go receipt has expired or has a future execution time")
	}
	if body.Status != "passed" {
		return Body{}, errors.New("observed verification did not pass")
	}
	return body, nil
}
