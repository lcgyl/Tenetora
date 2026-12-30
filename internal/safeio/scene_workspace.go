package safeio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
)

// PrepareSDKWorkspace creates one originally empty working directory. Its
// contents never acquire creator-ledger entries from SDK discovery.
func (t *PrivateTemp) PrepareSDKWorkspace(ctx context.Context, name string) error {
	if t == nil {
		return ErrChanged
	}
	parts, err := components(name)
	if err != nil || len(parts) != 1 {
		return errors.Join(ErrChanged, err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.producer != nil || t.sdkWorkspace != "" || t.sandboxStore == nil || t.sandboxName == "" || len(t.directoryProtection) != 0 || len(t.sceneReadGuards) != 0 || t.sandboxName == name {
		return ErrChanged
	}
	if err := t.checkLocked(ctx); err != nil {
		return err
	}
	if err := t.store.EnsureDirectory(ctx, name); err != nil {
		return err
	}
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	entry := t.inventory.entries[name]
	if entry == nil || !entry.directory() {
		return ErrChanged
	}
	file, err := t.created.Open(name)
	if err != nil {
		return err
	}
	entries, readErr := file.ReadDir(1)
	closeErr := file.Close()
	if len(entries) != 0 || readErr != nil && readErr != io.EOF || closeErr != nil {
		return errors.Join(ErrChanged, readErr, closeErr)
	}
	t.sdkWorkspace = name
	return nil
}

func (t *PrivateTemp) SDKWorkspacePath() string {
	if t == nil || t.sdkWorkspace == "" {
		return ""
	}
	return filepath.Join(t.path, t.sdkWorkspace)
}

// CheckSDKWorkspace must run only after the caller has confirmed writer
// closure. It checks the original directory and refuses even one leftover
// name; it neither registers nor removes any discovered SDK object.
func (t *PrivateTemp) CheckSDKWorkspace(ctx context.Context) error {
	if t == nil {
		return ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sdkWorkspace == "" {
		return nil
	}
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	if err := t.checkRootIdentityLocked(ctx); err != nil {
		return err
	}
	entry := t.inventory.entries[t.sdkWorkspace]
	if entry == nil || !entry.directory() {
		return ErrChanged
	}
	if err := entry.check(ctx, t.created, t.sdkWorkspace); err != nil {
		return fmt.Errorf("SDK workspace original changed: %w", err)
	}
	file, err := t.created.Open(t.sdkWorkspace)
	if err != nil {
		return err
	}
	entries, readErr := file.ReadDir(1)
	closeErr := file.Close()
	if len(entries) != 0 {
		return fmt.Errorf("SDK workspace contains an unowned residual object; original scene retained: %w", ErrChanged)
	}
	if readErr != nil && readErr != io.EOF || closeErr != nil {
		return errors.Join(ErrChanged, readErr, closeErr)
	}
	return nil
}
