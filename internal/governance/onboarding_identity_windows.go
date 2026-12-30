package governance

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func onboardingInstance(facts safeio.MetadataFacts) (string, error) {
	const prefix = "windows-v1-"
	if !strings.HasPrefix(facts.NativeID, prefix) {
		return "", errors.New("onboarding metadata native identity is invalid")
	}
	parts := strings.Split(strings.TrimPrefix(facts.NativeID, prefix), "-")
	if len(parts) != 2 || len(parts[0]) != 16 || len(parts[1]) != 32 || strings.ToLower(facts.NativeID) != facts.NativeID {
		return "", errors.New("onboarding metadata native identity is invalid")
	}
	for _, part := range parts {
		raw, err := hex.DecodeString(part)
		if err != nil || strings.Trim(part, "0") == "" || len(raw) == 0 {
			return "", errors.New("onboarding metadata native identity is invalid")
		}
	}
	if facts.Kind != "file" && facts.Kind != "directory" {
		return "", errors.New("onboarding metadata kind is unsupported")
	}
	return digest([]byte("tenetora-go-onboarding-instance\x00windows-v1\x00" + facts.NativeID + "\x00" + facts.Kind)), nil
}
