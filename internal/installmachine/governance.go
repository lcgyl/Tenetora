package installmachine

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
)

type governanceKeep struct {
	input     *governance.MachineKeep
	target    *installcoord.Target
	prepared  bool
	namespace *installcoord.PreparedTarget
}

type governancePrivacyEvent struct {
	Key         string                               `json:"key"`
	Preparation governance.MachinePrivacyPreparation `json:"preparation"`
}

type governanceNamespaceEvent struct {
	Key      string `json:"key"`
	NativeID string `json:"native_id"`
}

func governanceKey(unit installplan.Unit) string { return unit.Key + ":governance" }

func captureGovernanceKeep(ctx context.Context, unit installplan.Unit, home string, now time.Time, policy *governance.MachineGitPolicy) (out *governanceKeep, returned error) {
	out = &governanceKeep{}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, out.close())
			out = nil
		}
	}()
	var err error
	out.target, err = captureGovernanceNamespace(ctx, unit)
	if err != nil {
		return out, err
	}
	out.input, err = governance.CaptureMachineGovernance(ctx, unit.ProjectPath, home, now, policy)
	if err != nil {
		return out, err
	}
	if out.input.Classification().Status != unit.Governance.Classification {
		return out, errors.New("selected governance classification changed")
	}
	facts, err := out.target.Facts()
	if err != nil {
		return out, err
	}
	if err := out.input.CheckCanonicalIdentity(facts.TargetID); err != nil {
		return out, err
	}
	return out, out.check(ctx)
}

func captureGovernanceNamespace(ctx context.Context, unit installplan.Unit) (*installcoord.Target, error) {
	// The governance directory and its sibling SDK surface can participate
	// in the same transaction without treating the whole project as writable.
	path := filepath.Join(unit.ProjectPath, governance.Canonical)
	target, err := installcoord.Capture(ctx, path)
	if err != nil {
		return nil, err
	}
	facts, err := target.Facts()
	if err != nil || facts.Path != path {
		return nil, errors.Join(errors.New("governance namespace differs from the selected project path"), err, target.Close())
	}
	return target, nil
}

func (g *governanceKeep) check(ctx context.Context) error {
	namespaceCheck := g.target.Check
	if g.namespace != nil {
		namespaceCheck = g.namespace.Check
	}
	if g.prepared {
		return errors.Join(namespaceCheck(ctx), g.input.CheckNormalization(ctx))
	}
	return errors.Join(namespaceCheck(ctx), g.input.Check(ctx))
}

func (g *governanceKeep) prepareLegacyNamespace(ctx context.Context, lease *installcoord.Lease) (string, error) {
	selected, err := g.target.PrepareSelected(ctx, lease)
	g.namespace = selected
	if err != nil {
		return "", err
	}
	return g.input.BindPreparedLegacyNamespace(ctx, selected)
}

func (g *governanceKeep) close() (returned error) {
	if g == nil {
		return nil
	}
	if g.input != nil {
		returned = g.input.Close()
	}
	returned = errors.Join(returned, g.namespace.Close())
	if g.target != nil {
		returned = errors.Join(returned, g.target.Close())
	}
	return returned
}

func checkGovernanceKeeps(ctx context.Context, values []*governanceKeep) error {
	for _, value := range values {
		if err := value.check(ctx); err != nil {
			return err
		}
	}
	return nil
}

func governanceRegistration(unit installplan.Unit, value governance.Classification) installregistry.ProjectRegistration {
	return installregistry.ProjectRegistration{Path: unit.ProjectPath, Surfaces: map[string][]string{}, Governance: &installregistry.Governance{
		State: "canonical", Layout: governance.Canonical, Classification: value.Status, SourceFingerprint: value.SourceFingerprint,
	}}
}
