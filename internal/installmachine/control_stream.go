package installmachine

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const machineControlFormat = "tenetora-go-machine-control-v1"

type machineControlHeader struct {
	Format      string                  `json:"format"`
	Operation   string                  `json:"operation"`
	BeforeSHA   string                  `json:"before_sha256"`
	BeforeProof safeio.PublicationProof `json:"before_proof"`
}

type machinePublicationEvent struct {
	Kind   string                   `json:"kind"`
	Phase  string                   `json:"phase"`
	Proof  safeio.PublicationProof  `json:"proof"`
	Before *safeio.PublicationProof `json:"before,omitempty"`
}

// The original control-stream inode and its immutable header are bound into
// active/activation before any business preparation. Producer-ready references
// and proposed terminal proofs survive process exit before observed feedback.
func (j *machineJournal) createControlStream(ctx context.Context) error {
	name := j.recordPath("control.jsonl")
	if err := j.qualifyPath(ctx, name); err != nil {
		return err
	}
	raw, err := json.Marshal(machineControlHeader{machineControlFormat, j.id, j.beforeSHA, j.proof})
	if err != nil {
		return err
	}
	stream, ref, err := j.store.CreateControlJournal(ctx, name, raw, 64*1024*1024)
	if stream != nil {
		j.stream = stream
		j.streamRef = &ref
	}
	return err
}

func (j *machineJournal) recordPublication(ctx context.Context, phase string, proof safeio.PublicationProof) error {
	if j.stream == nil {
		// Before snapshots are sealed prior to creating the stream and are
		// authenticated by the complete immutable Before index instead.
		return nil
	}
	raw, err := json.Marshal(machinePublicationEvent{Kind: "control-publication", Phase: phase, Proof: proof})
	if err != nil {
		return err
	}
	result, err := j.stream.Append(ctx, raw)
	if err == nil && (!result.Appended || !result.Durable || result.RecoveryRequired) {
		err = errors.New("machine control publication reference was not durably recorded")
	}
	if result.Appended {
		if j.publications == nil {
			j.publications = map[string]safeio.PublicationProof{}
		}
		j.publications[proof.Path] = proof
	}
	if phase == "issued" {
		if proof.Path == j.recordPath("terminal.json") && (result.Appended || result.Durable || result.RecoveryRequired) {
			j.terminalReferenceEscaped = true
		}
		return safeio.PublicationReferenceError(proof, result, err)
	}
	return err
}
