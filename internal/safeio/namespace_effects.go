package safeio

import "errors"

// A later fence, flush or close error must not erase an actual namespace
// change. This is an observation, never authority to repeat the operation.
type namespaceEffectsError struct{ cause error }

func (e *namespaceEffectsError) Error() string {
	return "filesystem change completed; later checks failed: " + e.cause.Error()
}
func (e *namespaceEffectsError) Unwrap() error          { return e.cause }
func (e *namespaceEffectsError) NamespaceApplied() bool { return e != nil }

func retainNamespaceEffects(err error, changed bool) error {
	if err == nil || !changed {
		return err
	}
	var applied interface{ NamespaceApplied() bool }
	if errors.As(err, &applied) && applied.NamespaceApplied() {
		return err
	}
	return &namespaceEffectsError{cause: err}
}
