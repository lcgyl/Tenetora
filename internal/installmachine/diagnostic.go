package installmachine

import (
	"errors"
	"runtime"
	"syscall"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// FailureDiagnostic preserves an actionable storage reason when OS error
// messages place it after long paths. All detail still uses bounded redaction.
func FailureDiagnostic(err error) string {
	prefix := ""
	switch {
	case errors.Is(err, syscall.ENOSPC):
		prefix = "Insufficient disk space: "
	case errors.Is(err, syscall.EROFS):
		prefix = "Read-only file system: "
	case runtime.GOOS == "windows":
		switch {
		case errors.Is(err, syscall.Errno(39)), errors.Is(err, syscall.Errno(112)):
			prefix = "Insufficient disk space: "
		case errors.Is(err, syscall.Errno(19)):
			prefix = "Read-only file system: "
		}
	}
	// The native refusal must precede potentially long runtime/store wrappers;
	// otherwise bounded redaction can erase it while keeping only the context.
	// Structured result fields retain publication/durability/recovery facts.
	var publication *safeio.PrivateRuntimeError
	if errors.As(err, &publication) && publication.Cause != nil {
		return inputguard.RedactOutput(prefix + publication.Cause.Error())
	}
	return inputguard.RedactOutput(prefix + err.Error())
}
