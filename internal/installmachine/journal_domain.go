package installmachine

import "github.com/lcgyl/tenetora/internal/strictjson"

// Domain selects the explicit typed request and extra-record policy. The
// original descriptor, stream, Before, history and native proofs stay common.
// Payload bytes never select their own domain.
type journalIntentDomain struct {
	decodeIntent func(*restartJournal, []byte) error
	allowExtra   func(*restartJournal, string) bool
}

func machineJournalIntentDomain() journalIntentDomain {
	return journalIntentDomain{
		decodeIntent: func(r *restartJournal, raw []byte) error {
			if strictjson.Decode(raw, &r.intent) != nil || r.intent.Format != machineIntentFormat {
				return ErrRecovery
			}
			return nil
		},
		allowExtra: func(r *restartJournal, name string) bool {
			return name == r.journal.recordPath("codex-before.toml") && r.intent.Request.CodexLegacyRepair
		},
	}
}
func (d journalIntentDomain) resolved() (journalIntentDomain, error) {
	if d.decodeIntent == nil {
		if d.allowExtra != nil {
			return journalIntentDomain{}, ErrRecovery
		}
		return machineJournalIntentDomain(), nil
	}
	return d, nil
}
