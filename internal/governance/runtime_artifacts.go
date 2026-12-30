package governance

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// VerifiedChangePublicationAnchors identifies recovery bookkeeping, not human
// change reports. Only exact, currently present anchor locations authenticated
// by retained native plan/publication records AND actual inode/bytes/mode are
// returned. Filename shape alone never exempts anything. This function does
// not load/repair the derived init pointer, clean anchors, or publish state.
func VerifiedChangePublicationAnchors(ctx context.Context, store *safeio.Store) ([]string, error) {
	result := []string{}
	if store == nil {
		return result, errors.New("runtime artifact inspection requires an explicit project store")
	}
	entries, err := store.ReadDirBounded(ctx, changesRoot, 10000)
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	present := map[string]bool{}
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			present[changesRoot+"/"+entry.Name()] = true
		}
	}
	retained, err := history.ReadRetained(ctx, store)
	if err != nil {
		return result, err
	}
	plans := map[string]initEvent{}
	publications := map[string][]history.Event{}
	interested := map[string]bool{}
	for _, event := range retained.Events {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if event.Body.OwnerID != initOwner || event.Body.SessionID != "" {
			continue
		}
		switch event.Body.Kind {
		case initPlanKind:
			var facts initEvent
			if strictjson.DecodeFields(event.Body.Data, &facts, "transaction_id", "plan_sha256", "state") != nil || !initIDPattern.MatchString(facts.ID) || len(facts.SHA) != 64 || facts.State != "applying" {
				return nil, errors.New("runtime artifact original plan record is invalid")
			}
			if _, duplicate := plans[facts.ID]; duplicate {
				return nil, errors.New("runtime artifact plan identity is duplicated")
			}
			plans[facts.ID] = facts
		case initPublicationKind:
			var facts initPublicationEvent
			if strictjson.DecodeFields(event.Body.Data, &facts, "transaction_id", "plan_sha256", "index", "proof") != nil {
				return nil, errors.New("runtime artifact publication record is invalid")
			}
			plan, exists := plans[facts.ID]
			if !exists || facts.SHA != plan.SHA {
				return nil, errors.New("runtime artifact publication has no preceding original plan")
			}
			publications[facts.ID] = append(publications[facts.ID], event)
			if present[facts.Proof.Anchor] && strings.HasPrefix(facts.Proof.Anchor, changesRoot+"/") && !strings.Contains(strings.TrimPrefix(facts.Proof.Anchor, changesRoot+"/"), "/") {
				interested[facts.ID] = true
			}
		}
	}
	if len(interested) == 0 {
		return result, ctx.Err()
	}
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return nil, err
	}
	if err := stateformat.Validate(marker, store); err != nil {
		return nil, err
	}
	ids := []string{}
	for id := range interested {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		facts := plans[id]
		raw, err := store.ReadFile(initPlanPath(id), strictjson.MaxBytes)
		var plan initTransaction
		if err != nil || digest(raw) != facts.SHA || strictjson.Decode(raw, &plan) != nil || verifyInitPlan(plan, store) != nil || plan.ID != id {
			return nil, errors.New("runtime artifact immutable plan cannot be authenticated")
		}
		proofs, err := initPublicationProofsFromEvents(publications[id], initPointer{ID: id, SHA: facts.SHA}, plan)
		if err != nil {
			return nil, err
		}
		for _, proof := range proofs {
			if !present[proof.Anchor] || !strings.HasPrefix(proof.Anchor, changesRoot+"/") || strings.Contains(strings.TrimPrefix(proof.Anchor, changesRoot+"/"), "/") {
				continue
			}
			content, input, err := store.SelectPublicationInput(ctx, proof, proof.Anchor, maxInitFileBytes)
			if err != nil {
				continue
			}
			checkErr := input.Check(ctx, store, proof.Anchor)
			closeErr := input.Close()
			if checkErr != nil || closeErr != nil || digest(content) != proof.SHA {
				continue
			}
			result = append(result, proof.Anchor)
		}
	}
	slices.Sort(result)
	return slices.Compact(result), ctx.Err()
}
