//go:build darwin

package safeio

// Darwin SDK sys/syscall.h: renameatx_np and linkat; sys/stdio.h: RENAME_EXCL.
const renameExclusiveTrap = 488
const renameExclusiveFlag = 4
const linkAtTrap = 471
