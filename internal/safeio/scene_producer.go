package safeio

import (
	"context"
	"errors"
)

// SceneProducer tracks one SDK invocation in an original private namespace.
// Starting or finishing a process is not creation proof for files found later.
// Only original creator-ledger entries authorize cleanup; unknown outputs and
// changed originals keep the entire scene intact.
type SceneProducer struct {
	scene    *PrivateTemp
	finished bool
}

func (t *PrivateTemp) BeginProducer(ctx context.Context) (*SceneProducer, error) {
	if t == nil {
		return nil, ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	if t.producer != nil {
		return nil, errors.New("private scene already has an active producer")
	}
	if err := t.checkInventoryLocked(ctx); err != nil {
		return nil, err
	}
	producer := &SceneProducer{scene: t}
	if t.inventory.entries == nil {
		t.inventory.entries = map[string]*sceneEntry{}
	}
	t.producer = producer
	return producer, nil
}

// Finish revalidates the exact creator inventory after process-tree closure.
// It never refreshes original bytes or adopts discovered objects.
func (p *SceneProducer) Finish(ctx context.Context, processTreeClean bool) (returned error) {
	if p == nil || p.scene == nil {
		return ErrChanged
	}
	t := p.scene
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	if p.finished || t.producer != p || t.closed {
		return ErrChanged
	}
	p.finished = true
	defer func() {
		t.producer = nil
		if returned != nil {
			t.inventory.err = errors.Join(t.inventory.err, returned)
		}
	}()
	if !processTreeClean {
		return errors.New("private producer process tree is not confirmed closed; scene retained")
	}
	return t.checkInventoryLocked(ctx)
}
