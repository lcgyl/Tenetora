//go:build windows

package safeio

import (
	"context"
	"errors"
	"strings"
)

const windowsRuntimeAliasFormat = "tenetora-go-runtime-junction-alias-windows-v1"
const windowsRuntimeAliasAnchorFormat = "tenetora-go-runtime-junction-alias-anchor-windows-v1"

// These two exact directory aliases expose the complete version authenticated
// separately by the domain. Neither is an ordinary directory or input source.
func windowsFixedRuntimeAlias(relative, target string) bool {
	return relative == "bin" && target == "current/bin" || relative == "source" && target == "current"
}

// The original current remains held without delete sharing through publication
// or inspection. A late replacement cannot become this operation's current.
func (s *Store) holdWindowsRuntimeCurrent(ctx context.Context, current SymlinkProof) (release func() error, err error) {
	if current.Format != windowsJunctionFormat || current.Path != "current" || !strings.HasPrefix(current.TargetRoot, "releases/") || strings.Count(current.TargetRoot, "/") != 1 {
		return nil, ErrChanged
	}
	ctx = context.WithValue(ctx, windowsPublicLinkReadKey{}, true)
	parent, link, err := s.selectWindowsProofLink(ctx, current, current.Path, false, true)
	if err != nil {
		return nil, err
	}
	return func() error { return errors.Join(link.Close(), parent.Close()) }, nil
}

// PublishWindowsRuntimeAlias publishes only bin -> current/bin or source ->
// current. Its proof binds the alias and its home, not the bytes of a release.
// The caller must authenticate the complete current inventory before calling.
// No preexisting ordinary directory or same-target link is adopted.
func (s *Store) PublishWindowsRuntimeAlias(ctx context.Context, relative string, current SymlinkProof, authorize func(SymlinkProof) error) (out SymlinkProof, returned error) {
	target := "current"
	if relative == "bin" {
		target = "current/bin"
	}
	if !windowsFixedRuntimeAlias(relative, target) {
		return out, ErrChanged
	}
	release, err := s.holdWindowsRuntimeCurrent(ctx, current)
	if err != nil {
		return out, err
	}
	applied := false
	defer func() {
		returned = errors.Join(returned, release())
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	if authorize == nil {
		return out, ErrChanged
	}
	kind, _ := windowsDirectoryLinkKindFor(windowsRuntimeAliasFormat)
	out, returned = s.publishWindowsDirectoryLink(ctx, relative, target, current.ParentID, current.ParentID, nil, func(p SymlinkProof) error {
		if err := authorize(p); err != nil {
			return err
		}
		return s.CheckSymlink(ctx, current)
	}, kind)
	var effect interface{ NamespaceApplied() bool }
	applied = returned == nil || (errors.As(returned, &effect) && effect.NamespaceApplied())
	if returned == nil {
		returned = s.CheckSymlink(ctx, current)
	}
	return out, returned
}

// CheckWindowsRuntimeAlias requires the separately authenticated current proof;
// the generic directory-link check deliberately does not certify fixed aliases.
func (s *Store) CheckWindowsRuntimeAlias(ctx context.Context, alias, current SymlinkProof) (returned error) {
	if alias.Format != windowsRuntimeAliasFormat || !windowsFixedRuntimeAlias(alias.Path, alias.TargetRoot) || alias.TargetID != current.ParentID {
		return ErrChanged
	}
	release, err := s.holdWindowsRuntimeCurrent(ctx, current)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, release()) }()
	if err := s.checkWindowsSymlinkRead(ctx, alias, alias.Path, true); err != nil {
		return err
	}
	return s.CheckSymlink(ctx, current)
}
