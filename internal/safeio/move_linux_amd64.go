//go:build linux && amd64

package safeio

import "syscall"

const renameExclusiveTrap = 316 // renameat2
const renameExclusiveFlag = 1   // RENAME_NOREPLACE
const linkAtTrap = syscall.SYS_LINKAT
