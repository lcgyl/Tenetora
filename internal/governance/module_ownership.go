package governance

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func initDerivedPath(relative string) bool {
	return moduleEvidencePath(relative) || relative == modulesIndexPath || relative == factCachePath || relative == Canonical+"/state/current-evidence.json" || relative == changesIndex || changeManagedPath(relative)
}

func moduleEvidencePath(relative string) bool {
	prefix := Canonical + "/state/modules/"
	if !strings.HasPrefix(relative, prefix) || !strings.HasSuffix(relative, "/evidence.json") || !validReference(relative) {
		return false
	}
	slug := strings.TrimSuffix(strings.TrimPrefix(relative, prefix), "/evidence.json")
	return slug != "" && !strings.Contains(slug, "/")
}
func moduleHintReferences(hints []moduleUnitHint, relative string) bool {
	for _, hint := range hints {
		if hint.Evidence == relative {
			return true
		}
	}
	return false
}

func moduleContentEqual(a, b []byte) bool {
	var before, after map[string]any
	if strictjson.DecodeBounded(a, &before, maxInitFileBytes) != nil || strictjson.DecodeBounded(b, &after, maxInitFileBytes) != nil || before == nil || after == nil {
		return false
	}
	delete(before, "updated_at")
	delete(after, "updated_at")
	return reflect.DeepEqual(before, after)
}

type initDerivedVersion struct {
	SHA      string
	Mode     fs.FileMode
	Proof    safeio.PublicationProof
	Order    uint64
	OriginID string
}

// Only original native plans with a retained applied terminal event establish
// derived-output ownership. A JSON shape, old Python state or a user-created
// file is never sufficient. Loss of retained provenance means preservation.
func initDerivedProvenance(ctx context.Context, store *safeio.Store) (map[string]initDerivedVersion, []safeio.PublicationProof, []initTransaction, error) {
	retained, err := history.ReadRetained(ctx, store)
	if err != nil {
		return nil, nil, nil, err
	}
	plans := map[string]string{}
	states := map[string]string{}
	order := []string{}
	for _, event := range retained.Events {
		if event.Body.OwnerID != initOwner || event.Body.SessionID != "" || event.Body.Kind != initPlanKind && event.Body.Kind != initResultKind {
			continue
		}
		var facts initEvent
		if strictjson.DecodeFields(event.Body.Data, &facts, "transaction_id", "plan_sha256", "state") != nil || !initIDPattern.MatchString(facts.ID) || len(facts.SHA) != 64 {
			return nil, nil, nil, errors.New("invalid initialization provenance")
		}
		if event.Body.Kind == initPlanKind {
			plans[facts.ID] = facts.SHA
			continue
		}
		if plans[facts.ID] != facts.SHA {
			return nil, nil, nil, errors.New("module provenance has no retained original plan")
		}
		states[facts.ID] = facts.State
		if facts.State == "applied" {
			order = append(order, facts.ID)
		}
	}
	result := map[string]initDerivedVersion{}
	all := []safeio.PublicationProof{}
	applied := []initTransaction{}
	orders := map[string]uint64{}
	for position, id := range order {
		orders[id] = uint64(position + 1)
	}
	origins := map[string]string{}
	for _, id := range order {
		if states[id] != "applied" {
			continue
		}
		raw, err := store.ReadFile(initPlanPath(id), strictjson.MaxBytes)
		var plan initTransaction
		if err != nil || digest(raw) != plans[id] || strictjson.Decode(raw, &plan) != nil || verifyInitPlan(plan, store) != nil {
			return nil, nil, nil, errors.New("derived module ownership plan is invalid")
		}
		proofs, err := initPublicationProofsFromEvents(retained.Events, initPointer{ID: id, SHA: plans[id]}, plan)
		if err != nil {
			return nil, nil, nil, err
		}
		applied = append(applied, plan)
		for _, operation := range plan.Operations {
			if !initDerivedPath(operation.Path) {
				continue
			}
			if operation.Delete {
				delete(result, operation.Path)
			} else {
				proof, exists := proofs[operation.Index]
				if !exists {
					return nil, nil, nil, errors.New("applied module has no original publication identity")
				}
				all = append(all, proof)
				origin := operation.ChangeOriginID
				if info, ok := classifyChange(operation.Path); ok {
					key := info.ActivePath + "\x00" + operation.AfterSHA + fmt.Sprint(operation.AfterMode)
					if origin == "" {
						origin = origins[key]
					}
					if origin == "" {
						origin = id
					}
					origins[key] = origin
				}
				if origin == "" {
					origin = id
				}
				if orders[origin] == 0 {
					return nil, nil, nil, errors.New("native change origin is not retained")
				}
				result[operation.Path] = initDerivedVersion{SHA: operation.AfterSHA, Mode: fs.FileMode(operation.AfterMode), Proof: proof, Order: orders[origin], OriginID: origin}
			}
		}
	}
	return result, all, applied, ctx.Err()
}

func knownInitDerivedOutputs(ctx context.Context, store *safeio.Store) (map[string]initDerivedVersion, error) {
	outputs, _, _, err := initDerivedProvenance(ctx, store)
	if err != nil {
		return nil, err
	}
	for path, output := range outputs {
		if store.CheckPublication(ctx, output.Proof) != nil {
			delete(outputs, path)
		}
	}
	private := []string{}
	for _, output := range outputs {
		private = append(private, output.Proof.Anchor)
	}
	if len(private) > 0 {
		if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), private); err != nil {
			return nil, err
		}
	}
	return outputs, ctx.Err()
}

// Run only after terminal recovery, when no unresolved operation can need an
// older input inode. Keep live outputs pinned across invocations; discard only
// exact stale private anchors, never unknown files or redirected parents.
func cleanupObsoleteInitAnchors(ctx context.Context, store *safeio.Store) error {
	_, proofs, _, err := initDerivedProvenance(ctx, store)
	if err != nil {
		return err
	}
	for _, proof := range proofs {
		if store.CheckPublication(ctx, proof) == nil {
			continue
		}
		if store.CheckPublicationFile(ctx, proof, proof.Anchor) != nil {
			continue
		}
		if err := store.CleanupPublication(ctx, proof); err != nil {
			return err
		}
	}
	return ctx.Err()
}
