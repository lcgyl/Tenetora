package safeio

// nativeInputProfile is selected only by an explicit mutation or by a proof
// that already declares its seal. It is never inferred from a Go mode label.
type nativeInputProfile interface {
	Check() error
	Close() error
	Seal() string
}

func inputProfileSeal(input *retainedInput) string {
	if input == nil || input.nativeProfile == nil {
		return ""
	}
	return input.nativeProfile.Seal()
}
