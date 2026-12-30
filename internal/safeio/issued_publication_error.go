package safeio

import "errors"

// issuedPublicationError preserves a producer's already escaped proposal on a
// rejected authorization. It grants no authority to publish or recover it.
// The Store matches the complete proof to its own still-held candidate.
type issuedPublicationError struct {
	proof PublicationProof
	cause error
}

func (e *issuedPublicationError) Error() string { return e.cause.Error() }
func (e *issuedPublicationError) Unwrap() error { return e.cause }

// RetainIssuedPublication reports a failed authorization after its exact proof
// escaped to a retained owner record. The original rejection is preserved;
// only this proposal's own anchor and temporary names survive normal cleanup.
// A nil cause remains nil. Callers must not use this to turn failed durability
// confirmation into authorization or infer commitment from retained files.
func RetainIssuedPublication(proof PublicationProof, cause error) error {
	if cause == nil {
		return nil
	}
	return &issuedPublicationError{proof: proof, cause: cause}
}

// PublicationReferenceError preserves the exact proposal if an append wrote or
// may have written its reference before failing. A failed append still fails
// authorization. A complete reference needs fresh barriers on a later retry;
// an unknown/partial tail remains subject to its journal's normal refusal.
func PublicationReferenceError(proof PublicationProof, outcome ControlJournalOutcome, cause error) error {
	if cause != nil && (outcome.Appended || outcome.Durable || outcome.RecoveryRequired) {
		return RetainIssuedPublication(proof, cause)
	}
	return cause
}

func retainsIssuedPublication(err error, proof PublicationProof) bool {
	var retained *issuedPublicationError
	return errors.As(err, &retained) && retained != nil && retained.proof == proof
}
