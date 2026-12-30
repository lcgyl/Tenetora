package safeio

import (
	"errors"
	"fmt"
)

// Only NewPrivateTemp issues this diagnostic after an observed creation or
// an explicitly uncertain native creation result. It grants no cleanup rights.
type privateTempRetentionError struct {
	scene string
	cause error
}

func (e *privateTempRetentionError) Error() string {
	return fmt.Sprintf("private temporary scene retained at %s: %v", e.scene, e.cause)
}
func (e *privateTempRetentionError) Unwrap() error                    { return e.cause }
func (e *privateTempRetentionError) RetainedPrivateTempScene() string { return e.scene }

// RetainedPrivateTempScene preserves a failed creator's diagnostic without
// exposing its handles, original object proofs or a deletion capability.
func RetainedPrivateTempScene(err error) string {
	var retained *privateTempRetentionError
	if errors.As(err, &retained) {
		return retained.scene
	}
	return ""
}

func privateTempCreationRetained(err error) bool {
	var applied interface{ NamespaceApplied() bool }
	var uncertain interface{ TargetWritesUncertain() bool }
	return directoryRootFailed(err) || errors.As(err, &applied) && applied.NamespaceApplied() ||
		errors.As(err, &uncertain) && uncertain.TargetWritesUncertain()
}
