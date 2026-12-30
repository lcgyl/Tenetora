// Package buildinfo holds linker-set artifact identity, never checkout guesses.
package buildinfo

import (
	"bytes"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
)

// Development defaults must not impersonate an existing Python release.
// Release tooling will set these using -ldflags after candidate identity freezes.
var (
	Version = "0.0.0-go-dev"
	Commit  = "unknown"
	// Stamp holds the linker-issued identity read by release packaging.
	Stamp = ""
	// ReleaseIndexBase is set only when the release builder supplies a provider.
	ReleaseIndexBase = ""
)

const stampFields = `([0-9][0-9A-Za-z.-]{0,149})\|([a-f0-9]{40}|unknown)\|([a-f0-9]{64})\|([a-f0-9]{64})\|`

var (
	stampV1 = lazypattern.New(`^TENETORA_NATIVE_BUILD_V1\|` + stampFields)
	stampV2 = lazypattern.New(`^TENETORA_NATIVE_BUILD_V2\|` + stampFields + `((?:https://[A-Za-z0-9:/._~-]+)?)\|`)
)

type Identity struct {
	Version, Commit, SourceSHA256, ResourceSHA256 string
	ReleaseIndexBase                              string
}

func init() {
	if fields := stampV2.FindStringSubmatch(Stamp); fields != nil && fields[0] == Stamp && len(fields[5]) <= 4096 {
		Version, Commit, ReleaseIndexBase = fields[1], fields[2], fields[5]
	} else if fields := stampV1.FindStringSubmatch(Stamp); fields != nil && fields[0] == Stamp {
		Version, Commit = fields[1], fields[2]
	}
}

// ReadBinaryIdentity reads the version/source record without executing a
// foreign architecture. Packaging separately validates the binary and digest.
func ReadBinaryIdentity(binary []byte) (Identity, error) {
	prefix := []byte("TENETORA_NATIVE_BUILD_V")
	var found [][]byte
	for {
		start := bytes.Index(binary, prefix)
		if start < 0 {
			break
		}
		end := min(len(binary), start+len(prefix)+2+151+41+65+65+4097)
		fields := stampV2.FindSubmatch(binary[start:end])
		if fields == nil {
			fields = stampV1.FindSubmatch(binary[start:end])
		}
		if fields != nil && (len(fields) == 5 || len(fields[5]) <= 4096) {
			if found != nil && !bytes.Equal(found[0], fields[0]) {
				return Identity{}, errors.New("native executable contains conflicting build identities")
			}
			found = fields
		}
		binary = binary[start+len(prefix):]
	}
	if found == nil {
		return Identity{}, errors.New("native executable build identity is missing")
	}
	value := Identity{Version: string(found[1]), Commit: string(found[2]), SourceSHA256: string(found[3]), ResourceSHA256: string(found[4])}
	if len(found) == 6 {
		value.ReleaseIndexBase = string(found[5])
	}
	return value, nil
}
