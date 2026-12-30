package installunit

import (
	"context"
	"io/fs"
)

// IsRestoredAbsent qualifies the narrow plan-conflict exception for a retained
// empty surface after this producer's authenticated forward compensation. The
// current receipt, original Before, issued After, revision floor and operation
// chain were authenticated by capturePresent/selectRecovery. Neither decoded
// JSON nor the mere absence of files can create this fact.
func (p *MachineParticipant) IsRestoredAbsent(ctx context.Context) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false, fs.ErrClosed
	}
	if p.applied {
		return false, ErrConflict
	}
	if err := p.checkCaptured(ctx); err != nil {
		return false, err
	}
	if p.current.MachineRestore == nil || len(p.current.MachineRestore.Before) != 0 || len(p.current.Resources) != 0 || len(p.before.CurrentReceipt) == 0 {
		return false, nil
	}
	for _, r := range p.before.Resources {
		if r.Present {
			return false, nil
		}
	}
	return true, nil
}
