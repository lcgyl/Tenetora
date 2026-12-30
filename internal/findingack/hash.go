package findingack

import (
	"crypto/sha256"
	"encoding/hex"
)

func sha256Sum(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
