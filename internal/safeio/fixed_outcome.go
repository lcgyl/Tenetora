package safeio

// Keep the publication facts already observed by this writer while adopting
// the actual recovery's current record/cleanup obligation. A completed recovery
// retires its old marker even if a later owned resource fails to close.
func mergeRecoveredFixedOutcome(known, recovered FixedOutcome, failure error) FixedOutcome {
	// Some recovery failures carry their current obligation in FixedError;
	// the separately returned value may still describe the prior phase.
	if observed, ok := FixedOutcomeFromError(failure); ok {
		recovered = stickyFixedOutcome(recovered, observed)
	}
	resolved := recovered.Status != "" && !recovered.RecoveryRequired && recovered.RecoveryPath == ""
	value := stickyFixedOutcome(recovered, known)
	if resolved {
		value.RecoveryRequired = false
		value.RecoveryPath = recovered.RecoveryPath
		value.Status = recovered.Status
	}
	return value
}

// stickyFixedOutcome keeps authenticated process-local facts monotonic. A later
// unavailable namespace/receipt is uncertainty, not proof that an earlier real
// publication, terminal decision or durability confirmation did not happen.
func stickyFixedOutcome(value, known FixedOutcome) FixedOutcome {
	stronger := known.Committed && !value.Committed || known.Published && !value.Published || known.Durable && !value.Durable
	value.Committed = value.Committed || known.Committed
	value.Published = value.Published || known.Published
	value.Durable = value.Durable || known.Durable
	value.RecoveryRequired = value.RecoveryRequired || known.RecoveryRequired
	if value.Target == "" {
		value.Target = known.Target
	}
	if value.RecoveryPath == "" {
		value.RecoveryPath = known.RecoveryPath
	}
	if value.Status == "" || value.Status == "not-needed" || value.Status == "not-published" || stronger {
		if known.Status != "" {
			value.Status = known.Status
		}
	}
	return value
}
func retainFixedReturnFacts(value *FixedOutcome, returned *error, known *FixedOutcome) {
	resolved := *returned == nil && !value.RecoveryRequired
	status, path := value.Status, value.RecoveryPath
	*value = stickyFixedOutcome(*value, *known)
	if *returned == nil {
		if resolved {
			value.RecoveryRequired = false
			value.RecoveryPath = path
			value.Status = status
		}
		return
	}
	if existing, ok := FixedOutcomeFromError(*returned); ok {
		*value = stickyFixedOutcome(*value, existing)
	}
	if value.Committed || value.Published || value.Durable || value.RecoveryRequired {
		value.RecoveryRequired = true
		*returned = &FixedError{Outcome: *value, Cause: *returned}
	}
}
