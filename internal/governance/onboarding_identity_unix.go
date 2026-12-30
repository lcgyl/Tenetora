//go:build darwin || linux

package governance

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func onboardingInstance(facts safeio.MetadataFacts) (string, error) {
	parts := strings.Split(facts.NativeID, "-")
	if len(parts) != 3 || parts[0] != "unix" {
		return "", fmt.Errorf("onboarding metadata native identity is invalid")
	}
	dev, devErr := strconv.ParseUint(parts[1], 16, 64)
	ino, inoErr := strconv.ParseUint(parts[2], 16, 64)
	if devErr != nil || inoErr != nil || fmt.Sprintf("unix-%x-%x", dev, ino) != facts.NativeID {
		return "", fmt.Errorf("onboarding metadata native identity is invalid")
	}
	mode := uint64(facts.Mode.Perm())
	switch {
	case facts.Kind == "directory" && facts.Mode.IsDir():
		mode |= syscall.S_IFDIR
	case facts.Kind == "file" && facts.Mode.IsRegular():
		mode |= syscall.S_IFREG
	default:
		return "", fmt.Errorf("onboarding metadata kind is unsupported")
	}
	for _, bit := range []struct {
		goMode os.FileMode
		native uint64
	}{{os.ModeSetuid, syscall.S_ISUID}, {os.ModeSetgid, syscall.S_ISGID}, {os.ModeSticky, syscall.S_ISVTX}} {
		if facts.Mode&bit.goMode != 0 {
			mode |= bit.native
		}
	}
	return digest([]byte(fmt.Sprintf("%d:%d:%d", dev, ino, mode))), nil
}
