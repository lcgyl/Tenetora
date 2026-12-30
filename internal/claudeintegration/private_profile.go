package claudeintegration

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
)

// PrivateProfileIdentity initializes only the SDK's throwaway local identity.
// No user identity, credentials, approval or project trust is copied into it.
func PrivateProfileIdentity() ([]byte, error) {
	var raw [64]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"userID": hex.EncodeToString(raw[:32]), "machineID": hex.EncodeToString(raw[32:])})
}
