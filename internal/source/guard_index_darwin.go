package source

import (
	"fmt"
	"syscall"
)

func guardIndexChangeTime(stat *syscall.Stat_t) string {
	return fmt.Sprintf("%d/%d", stat.Ctimespec.Sec, stat.Ctimespec.Nsec)
}
