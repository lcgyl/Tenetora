package nativeinstall

import (
	"crypto/sha256"
	"encoding/hex"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const runtimeObservationDirectory = "state/go-v1/runtime-observations"

// IsObservationWriteTemporary identifies the observation writer's scratch
// namespace. A name in it carries no proof of ownership for deletion.
func IsObservationWriteTemporary(path string) bool {
	rest, ok := strings.CutPrefix(path, runtimeObservationDirectory+"/")
	platform, leaf, hasLeaf := strings.Cut(rest, "/")
	return ok && hasLeaf && platform != "" && strings.HasPrefix(leaf, ".tenetora-write-") && unitTemporary.MatchString(leaf)
}

// Ordinary machine data is separate from receipt/manifest identity. This table
// describes its structural boundary; it never proves ownership for deletion or
// validates a domain document on that domain's behalf.
func auxiliaryPath(path string) (directory bool, mode fs.FileMode, known bool) {
	if path == "logs" {
		return true, 0700, true
	}
	if installLogPath.MatchString(path) || legacyInstallLogPath.MatchString(path) {
		return false, 0600, true
	}
	if directory, mode, known := cliPathAuxiliaryPath(path); known {
		return directory, mode, known
	}
	if directory, mode, known := installUnitAuxiliaryPath(path); known {
		return directory, mode, known
	}
	if directory, mode, known := zcodeTransferAuxiliaryPath(path); known {
		return directory, mode, known
	}
	if directory, mode, known := governanceBackupAuxiliaryPath(path, false); known {
		return directory, mode, known
	}
	if strings.HasPrefix(path, "state/go-v1/") {
		rest := strings.Split(strings.TrimPrefix(path, "state/go-v1/"), "/")
		if len(rest) == 1 && unitTemporary.MatchString(rest[0]) {
			return false, 0600, true
		}
		if directory, mode, known := fixedAuxiliaryPath(rest, []string{"installations.json", ".installations.lock", "update-hint.json"}); known {
			return directory, mode, known
		}
	}
	switch path {
	case "state/go-v1/release-store":
		return true, 0700, true
	case StoreStatePath, StoreTransactionPath, StoreLockPath:
		return false, 0600, true
	case "state/go-v1/release-cleanup":
		return true, 0700, true
	case "state/go-v1/release-cleanup.json":
		return false, 0600, true
	case "state", "state/go-v1", runtimeObservationDirectory:
		return true, 0700, true
	case installregistry.RegistryPath, installregistry.LockPath,
		"state/go-v1/project-onboarding.json", "state/go-v1/.project-onboarding.lock",
		"state/go-v1/governance-migrations.json", "state/go-v1/.governance-migrations.lock",
		"state/go-v1/preferences.json", "state/go-v1/.preferences.lock",
		"state/go-v1/update-hint.json", "state/go-v1/.update-hint.lock",
		"state/go-v1/upgrade-transaction.json",
		"state/go-v1/runtime-owner-opencode.lock", "state/go-v1/runtime-owner-pi.lock", "state/go-v1/runtime-owner-cursor.lock":
		return false, 0600, true
	}
	const prefix = runtimeObservationDirectory + "/"
	if !strings.HasPrefix(path, prefix) {
		return false, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(path, prefix), "/")
	_, platforms, err := tenetora.PlatformResource()
	if err != nil {
		return false, 0, false
	}
	platform := false
	for _, name := range platforms {
		platform = platform || parts[0] == name
	}
	if !platform {
		return false, 0, false
	}
	if len(parts) == 1 {
		return true, 0700, true
	}
	if len(parts) == 2 && observationLeaf.MatchString(parts[1]) {
		return false, 0600, true
	}
	// A process can die after allocating its private candidate or journal
	// file, before there is a durable owner record. Inspect the installed
	// runtime with these files left in place, without trusting their contents.
	if IsObservationWriteTemporary(path) {
		return false, 0600, true
	}
	return false, 0, false
}

var observationLeaf = lazypattern.New(`^(?:[a-f0-9]{64}\.json|\.[a-f0-9]{64}\.lock)$`)
var installLogPath = lazypattern.New(`^logs/install-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{32}\.log$`)

// The historical POSIX bootstrap recorded text and event logs under the same
// UTC timestamp and shell process ID. Keep these files as opaque diagnostics.
var legacyInstallLogPath = lazypattern.New(`^logs/install-[0-9]{8}-[0-9]{6}-[1-9][0-9]*\.(?:log|jsonl)$`)

var unitID = lazypattern.New(`^[a-f0-9]{64}$`)
var unitTransactionID = lazypattern.New(`^[a-f0-9]{32}$`)
var unitTemporary = lazypattern.New(`^\.tenetora-(?:write|init-pub)-[a-f0-9]{32}$`)
var governanceRootID = lazypattern.New(`^[a-f0-9]{20}$`)

func auxiliaryEntryPath(name string, isDir bool) (bool, fs.FileMode, bool) {
	if directory, mode, known := governanceBackupAuxiliaryPath(name, isDir); known {
		return directory, mode, known
	}
	return auxiliaryPath(name)
}

func governanceBackupAuxiliaryPath(name string, isDir bool) (bool, fs.FileMode, bool) {
	const prefix = "state/go-v1/governance-migration-backups"
	if name == prefix {
		return true, 0700, true
	}
	if !strings.HasPrefix(name, prefix+"/") {
		return false, 0, false
	}
	pieces := strings.Split(strings.TrimPrefix(name, prefix+"/"), "/")
	if !governanceRootID.MatchString(pieces[0]) {
		return false, 0, false
	}
	if len(pieces) == 1 {
		return true, 0700, true
	}
	if !strings.HasPrefix(pieces[1], "ginit-") || !unitTransactionID.MatchString(strings.TrimPrefix(pieces[1], "ginit-")) {
		return false, 0, false
	}
	if len(pieces) == 2 {
		return true, 0700, true
	}
	if len(pieces) == 3 {
		switch pieces[2] {
		case ".harness", "adapters":
			return true, 0700, true
		case "inventory.json":
			return false, 0600, true
		}
	}
	if len(pieces) <= 67 && (pieces[2] == ".harness" || pieces[2] == "adapters") {
		for _, entry := range pieces[3:] {
			if safeio.ValidateComponent(entry) != nil {
				return false, 0, false
			}
		}
		if isDir {
			return true, 0700, true
		}
		return false, 0600, true
	}
	return false, 0, false
}

// These paths describe mutable installer bookkeeping, never runtime resource
// ownership or a successful installation. The install-unit reader validates
// its own records and pending recovery; this observer only recognizes kinds.
func installUnitAuxiliaryPath(path string) (bool, fs.FileMode, bool) {
	const base = "state/go-v1/install-units"
	if path == base {
		return true, 0700, true
	}
	if !strings.HasPrefix(path, base+"/") {
		return false, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(path, base+"/"), "/")
	if len(parts) == 0 || !unitID.MatchString(parts[0]) {
		return false, 0, false
	}
	if len(parts) == 1 {
		return true, 0700, true
	}
	leaves := []string{
		"current.json", "operation.json", "maintenance.json", "claude-retirement.json",
		"codex-retirement.json", "cursor-host-retirement.json", "dsh-retirement.json", "dsh-target.json", "opencode-retirement.json",
		"pi-retirement.json", "zcode-retirement.json",
	}
	rest := parts[1:]
	if rest[0] == "maintenance-retired" {
		return retiredUnitAuxiliaryPath(rest[1:])
	}
	if rest[0] == "transactions" {
		if len(rest) == 1 {
			return true, 0700, true
		}
		if !unitTransactionID.MatchString(rest[1]) {
			return false, 0, false
		}
		if len(rest) == 2 {
			return true, 0700, true
		}
		rest = rest[2:]
		leaves = []string{"intent.json", "terminal.json"}
	}
	if len(rest) == 1 {
		if rest[0] == ".lock" && len(parts) == 2 {
			return false, 0600, true
		}
		for _, leaf := range leaves {
			if rest[0] == leaf {
				return false, 0600, true
			}
		}
		if unitTemporary.MatchString(rest[0]) {
			return false, 0600, true
		}
	}
	return fixedAuxiliaryPath(rest, leaves)
}

// This is the private, finite namespace of one retired transaction. The
// installer authenticates the decision and exact publication/removal proofs;
// recognizing a storage shape never authorizes disposal.
func retiredUnitAuxiliaryPath(rest []string) (bool, fs.FileMode, bool) {
	if len(rest) == 0 {
		return true, 0700, true
	}
	if !unitTransactionID.MatchString(rest[0]) {
		return false, 0, false
	}
	if len(rest) == 1 {
		return true, 0700, true
	}
	leaf := rest[1]
	if len(rest) == 2 {
		if leaf == "intent.json" || leaf == "terminal.json" || unitTemporary.MatchString(leaf) {
			return false, 0600, true
		}
		if unitRemovalDirectory.MatchString(leaf) {
			return true, 0700, true
		}
		if strings.HasSuffix(leaf, ".receipt.json") && unitRemovalDirectory.MatchString(strings.TrimSuffix(leaf, ".receipt.json")) {
			return false, 0600, true
		}
	}
	if len(rest) == 3 && unitRemovalDirectory.MatchString(leaf) && (rest[2] == "receipt.json" || rest[2] == "value") {
		return false, 0600, true
	}
	return false, 0, false
}

var unitRemovalDirectory = lazypattern.New(`^\.tenetora-remove-[a-f0-9]{32}$`)

// The named domain supplies its exact mutable leaves. A fixed-publication
// marker is never a blanket exception for an arbitrary state subtree.
func fixedAuxiliaryPath(rest, leaves []string) (bool, fs.FileMode, bool) {
	for _, leaf := range leaves {
		sum := sha256.Sum256([]byte(leaf))
		marker := ".tenetora-fixed-" + hex.EncodeToString(sum[:])[:32]
		name := rest[0]
		directory := name == marker || strings.HasPrefix(name, marker+".prepare-") && unitTransactionID.MatchString(strings.TrimPrefix(name, marker+".prepare-"))
		if len(rest) == 1 {
			if directory {
				return true, 0700, true
			}
			if name == marker+".finalized.json" || name == marker+".cleanup.json" {
				return false, 0600, true
			}
			if strings.HasPrefix(name, marker+".prepare-") && strings.HasSuffix(name, ".cleanup.json") && unitTransactionID.MatchString(strings.TrimSuffix(strings.TrimPrefix(name, marker+".prepare-"), ".cleanup.json")) {
				return false, 0600, true
			}
		}
		if directory && len(rest) == 2 {
			switch rest[1] {
			case "proposal", "rolled-back-proposal", "previous", "journal.json", "committed.json", "retained-decision.json", "ordinary-cleanup.json":
				return false, 0600, true
			}
		}
	}
	return false, 0, false
}

// Transfers are ordinary installer bookkeeping. Only the transfer reader can
// authenticate the immutable chain, committed floor and exact resource proofs.
func zcodeTransferAuxiliaryPath(path string) (bool, fs.FileMode, bool) {
	const base = "state/go-v1/zcode-cache-transfers"
	if path == base {
		return true, 0700, true
	}
	if !strings.HasPrefix(path, base+"/") {
		return false, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(path, base+"/"), "/")
	if !unitID.MatchString(parts[0]) {
		return false, 0, false
	}
	if len(parts) == 1 {
		return true, 0700, true
	}
	if len(parts) == 2 && parts[1] == ".lock" {
		return false, 0600, true
	}
	if parts[1] == ".checkpoints" {
		return zcodePrefixCheckpointAuxiliaryPath(parts[2:])
	}
	if parts[1] == ".maintenance" {
		return zcodePrefixMaintenanceAuxiliaryPath(parts[2:])
	}
	if !unitTransactionID.MatchString(parts[1]) {
		return false, 0, false
	}
	return zcodeTransferRecordAuxiliaryPath(parts[2:])
}

func zcodeTransferRecordAuxiliaryPath(rest []string) (bool, fs.FileMode, bool) {
	if len(rest) == 0 {
		return true, 0700, true
	}
	if rest[0] == "captures" {
		if len(rest) == 1 {
			return true, 0700, true
		}
		if !unitID.MatchString(rest[1]) {
			return false, 0, false
		}
		if len(rest) == 2 {
			return true, 0700, true
		}
		if len(rest) == 3 && (unitTemporary.MatchString(rest[2]) || strings.HasSuffix(rest[2], ".json") && unitID.MatchString(strings.TrimSuffix(rest[2], ".json"))) {
			return false, 0600, true
		}
		return false, 0, false
	}
	if len(rest) == 1 {
		if unitTemporary.MatchString(rest[0]) {
			return false, 0600, true
		}
		switch rest[0] {
		case "intent.json", "commit.json", "progress.json", "settled.json", "registry-retired.json":
			return false, 0600, true
		}
	}
	return fixedAuxiliaryPath(rest, []string{"progress.json", "settled.json"})
}

// PATH journal structure is mutable installer data, never execution authority.
func cliPathAuxiliaryPath(value string) (bool, fs.FileMode, bool) {
	const base = "state/go-v1/cli-path"
	if value == base {
		return true, 0700, true
	}
	if !strings.HasPrefix(value, base+"/") {
		return false, 0, false
	}
	p := strings.Split(strings.TrimPrefix(value, base+"/"), "/")
	if len(p) == 1 && p[0] == ".lock" {
		return false, 0600, true
	}
	if !unitTransactionID.MatchString(p[0]) {
		return false, 0, false
	}
	if len(p) == 1 {
		return true, 0700, true
	}
	if len(p) == 2 && (p[1] == "operation.json" || unitTemporary.MatchString(p[1])) {
		return false, 0600, true
	}
	return fixedAuxiliaryPath(p[1:], []string{"operation.json"})
}
