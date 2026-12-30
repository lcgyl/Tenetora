// Package claim binds new Go verification declarations and observed runs to
// immutable content and retained journal facts. Goal completion additionally
// requires an immutable commit; Python execution authority is never adopted.
package claim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/completion"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const Format = completion.ClaimFormat
const Directory = stateformat.Directory + "/claims"
const lockPath = Directory + "/.claims.lock"
const eventKind = "verification-claim"

var recordID = lazypattern.New(`^gclaim-[0-9a-f]{32}$`)
var legacyRecordID = lazypattern.New(`^ah-claim-[0-9a-f]{32}$`)
var digest = lazypattern.New(`^[0-9a-f]{64}$`)
var runID = lazypattern.New(`^vrg-[0-9a-f]{32}$`)
var eventID = lazypattern.New(`^evtg-[0-9a-f]{32}$`)

type Request struct {
	Actor                                alignment.Identity
	AlignmentID, AttemptID, Kind, Status string
	Command, ExecutionReceipt            string
	Provider, Model                      string
	Scope, ExpectedArgv                  []string
	Resume                               bool
	ID                                   string
}

type Body struct {
	ID                   string                 `json:"record_id"`
	RootFingerprint      string                 `json:"root_fingerprint"`
	Actor                alignment.Identity     `json:"identity"`
	Kind                 string                 `json:"claim_kind"`
	Status               string                 `json:"verification_status"`
	CommandKind          string                 `json:"command_kind"`
	CommandSHA256        string                 `json:"command_sha256"`
	CommandLength        int                    `json:"command_length"`
	Scope                []string               `json:"verification_scope"`
	SourcePresent        bool                   `json:"source_present"`
	SourceFingerprint    string                 `json:"source_fingerprint"`
	SourceSnapshotSHA256 string                 `json:"source_snapshot_sha256"`
	Task                 alignment.ClaimContext `json:"task_binding"`
	Assurance            string                 `json:"execution_assurance"`
	RunID                string                 `json:"execution_run_id"`
	ExecutionReceipt     string                 `json:"execution_receipt"`
	ReceiptSHA256        string                 `json:"execution_receipt_sha256"`
	OriginEventID        string                 `json:"execution_origin_event_id"`
	OriginSequence       uint64                 `json:"execution_origin_sequence"`
	CreatedAt            time.Time              `json:"created_at"`
	Provider             string                 `json:"provider,omitempty"`
	Model                string                 `json:"model,omitempty"`
}

type Result struct {
	Format                string   `json:"format"`
	Status                string   `json:"status"`
	ClaimID               string   `json:"claim_id"`
	ClaimProof            string   `json:"claim_proof,omitempty"`
	Kind                  string   `json:"claim_kind"`
	VerificationStatus    string   `json:"verification_status"`
	Assurance             string   `json:"execution_assurance"`
	Scope                 []string `json:"verification_scope"`
	Sequence              uint64   `json:"journal_sequence"`
	ArtifactCommitted     bool     `json:"artifact_committed"`
	RecordCommitted       bool     `json:"record_committed"`
	CommitState           string   `json:"commit_state"`
	AuthorizationEligible bool     `json:"authorization_eligible"`
	Limitations           []string `json:"limitations"`
	CompletionCommitted   bool     `json:"completion_committed"`
	Warnings              []string `json:"warnings"`
	Provider              string   `json:"provider,omitempty"`
	Model                 string   `json:"model,omitempty"`
}

type metadata struct {
	ID     string `json:"claim_id"`
	SHA256 string `json:"claim_sha256"`
}

func hash(raw []byte) string   { value := sha256.Sum256(raw); return hex.EncodeToString(value[:]) }
func marshal(value any) []byte { raw, _ := json.Marshal(value); return raw }

func commandIdentity(command string) (string, error) {
	if command == "" || len(command) > 128*1024 || !utf8.ValidString(command) || strings.IndexByte(command, 0) >= 0 {
		return "", errors.New("a bounded exact verification command is required")
	}
	return hash(append([]byte("tenetora-go-command-text-v1\x00"), []byte(command)...)), nil
}

func validKind(kind, status string) bool {
	switch kind {
	case "partial-verification", "completion":
		return status == "passed"
	case "failed", "blocked":
		return status == "failed" || status == "blocked" || status == "skipped"
	default:
		return false
	}
}

func (value Body) validate() error {
	for _, metadata := range []string{value.Provider, value.Model} {
		if metadata != "" {
			clean, err := textpolicy.Safe(metadata, 4096)
			if err != nil || clean != metadata {
				return errors.New("claim execution metadata is unsafe or noncanonical")
			}
		}
	}
	if !recordID.MatchString(value.ID) || !digest.MatchString(value.RootFingerprint) || !digest.MatchString(value.CommandSHA256) || !validKind(value.Kind, value.Status) || value.CreatedAt.IsZero() || value.Scope == nil || value.CommandLength < 0 || value.CommandLength > 128*1024 {
		return errors.New("invalid Go claim identity, kind, command or status")
	}
	if err := alignment.ValidateClaimIdentity(value.Actor); err != nil {
		return err
	}
	if err := value.Task.Validate(); err != nil {
		return err
	}
	if value.Kind == "completion" && (len(value.Scope) != 0 || value.Task.ID == "" || value.Task.HandoffSHA256 == "" || value.Task.Status != "confirmed" && value.Task.Status != "accepted-with-risks" || value.Task.Lifecycle != "open" || value.Actor.ConversationID == "" || value.Actor.Tool == "unknown" || value.Task.AttemptID != "" && value.Task.AttemptStatus != "completed") {
		return errors.New("completion requires full project, explicit conversation/tool and an open audited handoff with completed attempt")
	}
	scopes, err := source.NormalizeContentScope(value.Scope)
	if err != nil || !bytes.Equal(marshal(scopes), marshal(value.Scope)) {
		return errors.New("invalid Go claim verification scope")
	}
	if value.SourcePresent {
		if !digest.MatchString(value.SourceFingerprint) || !digest.MatchString(value.SourceSnapshotSHA256) {
			return errors.New("claim source binding is incomplete")
		}
	} else if value.SourceFingerprint != "" || value.SourceSnapshotSHA256 != "" || value.Status == "passed" {
		return errors.New("passed claim lacks verified source content")
	}
	switch value.Assurance {
	case "declaration":
		if value.CommandKind != "text" || value.CommandLength == 0 || value.RunID != "" || value.ExecutionReceipt != "" || value.ReceiptSHA256 != "" || value.OriginEventID != "" || value.OriginSequence != 0 {
			return errors.New("declaration must not invent an observed execution")
		}
	case "observed":
		if value.CommandKind != "argv" || value.Status != "passed" || !runID.MatchString(value.RunID) || !eventID.MatchString(value.OriginEventID) || value.OriginSequence == 0 || !digest.MatchString(value.ReceiptSHA256) || value.ExecutionReceipt != stateformat.Directory+"/verification-runs/"+value.RunID+"/receipt.json" {
			return errors.New("observed claim has an invalid process origin")
		}
	default:
		return errors.New("unknown claim execution assurance")
	}
	return nil
}

func encode(value Body) ([]byte, string, error) {
	if err := value.validate(); err != nil {
		return nil, "", err
	}
	body, err := json.Marshal(value)
	if err != nil {
		return nil, "", err
	}
	digest := hash(body)
	raw, err := json.Marshal(struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}{Format, body, digest})
	if err != nil || len(raw) > strictjson.MaxBytes {
		return nil, "", errors.New("claim exceeds its wire size limit")
	}
	return raw, digest, nil
}

func decode(raw []byte) (Body, string, error) {
	var envelope struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &envelope, "format", "body", "sha256"); err != nil {
		return Body{}, "", err
	}
	if envelope.Format != Format || envelope.SHA256 != hash(envelope.Body) {
		return Body{}, "", errors.New("claim format or immutable bytes changed; Python claims are not adopted")
	}
	var body Body
	if err := completion.DecodeCandidateFields(envelope.Body, &body); err != nil {
		return Body{}, "", err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(envelope.Body, &fields)
	if err := strictjson.DecodeFields(fields["identity"], &body.Actor, "owner_id", "conversation_id", "conversation_continuity_id", "host_session_id", "tool"); err != nil {
		return Body{}, "", err
	}
	if err := strictjson.DecodeFields(fields["task_binding"], &body.Task, "alignment_id", "goal_fingerprint", "handoff_sha256", "alignment_status", "lifecycle_status", "execution_attempt_id", "execution_attempt_status"); err != nil {
		return Body{}, "", err
	}
	if body.Kind == "completion" {
		if _, err := completion.ValidateCandidateWire(envelope.Body); err != nil {
			return Body{}, "", err
		}
	}
	return body, envelope.SHA256, body.validate()
}

func path(id, name string) (string, error) {
	if !recordID.MatchString(id) || name != "claim.json" && name != "source.json" {
		return "", errors.New("only new Go claim locators are accepted")
	}
	return Directory + "/" + id + "/" + name, nil
}

func resultFor(body Body, sequence uint64) Result {
	status := "fail"
	proof := ""
	if body.Kind == "partial-verification" && body.Status == "passed" {
		status, proof = "pass", body.ID
	}
	if body.Kind == "completion" {
		status = "pending"
	}
	return Result{Format: Format, Status: status, ClaimID: body.ID, ClaimProof: proof, Kind: body.Kind, VerificationStatus: body.Status, Assurance: body.Assurance, Scope: body.Scope, Sequence: sequence, Provider: body.Provider, Model: body.Model,
		ArtifactCommitted: true, RecordCommitted: true, CommitState: "committed", Warnings: []string{}, Limitations: []string{"claim-does-not-authorize-git-deployment-or-release", "proof-is-a-local-context-binding-not-a-signature"}}
}
