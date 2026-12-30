package nativeinstall

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"strings"
)

var prefixCheckpointDirectory = lazypattern.New(`^checkpoint-[0-9]{20}-[a-f0-9]{64}$`)

func zcodePrivateGCLeaf(rest []string) (bool, fs.FileMode, bool) {
	if len(rest) == 1 {
		if unitTemporary.MatchString(rest[0]) {
			return false, 0600, true
		}
		if unitRemovalDirectory.MatchString(rest[0]) {
			return true, 0700, true
		}
		if strings.HasSuffix(rest[0], ".receipt.json") && unitRemovalDirectory.MatchString(strings.TrimSuffix(rest[0], ".receipt.json")) {
			return false, 0600, true
		}
	}
	if len(rest) == 2 && unitRemovalDirectory.MatchString(rest[0]) && (rest[1] == "receipt.json" || rest[1] == "value") {
		return false, 0600, true
	}
	return false, 0, false
}

func zcodeCheckpointTreeAuxiliaryPath(rest []string, retired bool) (bool, fs.FileMode, bool) {
	if len(rest) == 0 {
		return true, 0700, true
	}
	if len(rest) == 1 && (rest[0] == "checkpoint.json" || rest[0] == "publication.json") {
		return false, 0600, true
	}
	if len(rest) == 1 && unitTemporary.MatchString(rest[0]) {
		return false, 0600, true
	}
	if retired {
		return zcodePrivateGCLeaf(rest)
	}
	return false, 0, false
}

func zcodePrefixCheckpointAuxiliaryPath(rest []string) (bool, fs.FileMode, bool) {
	if len(rest) == 0 {
		return true, 0700, true
	}
	if !prefixCheckpointDirectory.MatchString(rest[0]) {
		return false, 0, false
	}
	return zcodeCheckpointTreeAuxiliaryPath(rest[1:], false)
}

func zcodeRetiredTransferTreeAuxiliaryPath(rest []string) (bool, fs.FileMode, bool) {
	if directory, mode, known := zcodeTransferRecordAuxiliaryPath(rest); known {
		return directory, mode, known
	}
	if len(rest) >= 2 && rest[0] == "captures" && unitID.MatchString(rest[1]) {
		return zcodePrivateGCLeaf(rest[2:])
	}
	return zcodePrivateGCLeaf(rest)
}

func zcodePrefixMaintenanceAuxiliaryPath(rest []string) (bool, fs.FileMode, bool) {
	if len(rest) == 0 {
		return true, 0700, true
	}
	if rest[0] == "retired" {
		if len(rest) == 1 {
			return true, 0700, true
		}
		if prefixCheckpointDirectory.MatchString(rest[1]) {
			return zcodeCheckpointTreeAuxiliaryPath(rest[2:], true)
		}
		if unitTransactionID.MatchString(rest[1]) {
			return zcodeRetiredTransferTreeAuxiliaryPath(rest[2:])
		}
		return false, 0, false
	}
	if len(rest) == 1 && rest[0] == "current.json" {
		return false, 0600, true
	}
	if len(rest) == 1 && unitTemporary.MatchString(rest[0]) {
		return false, 0600, true
	}
	return fixedAuxiliaryPath(rest, []string{"current.json"})
}
