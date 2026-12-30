//go:build linux && arm64

package safeio

import "syscall"

const renameExclusiveTrap = syscall.SYS_RENAMEAT2
const renameExclusiveFlag = 1 // RENAME_NOREPLACE
const linkAtTrap = syscall.SYS_LINKAT
