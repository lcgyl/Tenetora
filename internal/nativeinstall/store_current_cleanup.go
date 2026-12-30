package nativeinstall

type WindowsCurrentCleanupOutcome struct {
	Handled                 bool
	Removed                 []string
	Durable                 bool
	RecoveryRequired        bool
	TargetWrites            bool
	MaybeCreated            bool
	JournalAppended         bool
	JournalRecoveryRequired bool
}
