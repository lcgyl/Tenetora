// Package updatehint maintains bounded, advisory stable-release observations.
// These ordinary data never authorize installation or execution.
package updatehint

import (
	"context"
	"errors"
	"io/fs"
	"math/big"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/lazypattern"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Path = "state/go-v1/update-hint.json"
const LockPath = "state/go-v1/.update-hint.lock"
const LegacyPath = "state/update-hint.json"
const MaxBytes = 32 * 1024
const TTL = 24 * time.Hour

var ErrInvalid = errors.New("update hint metadata is invalid")

type Hint struct {
	Status, Latest string
	Available      bool
}

// Payload preserves the existing Go schema-one information wire.
type Payload struct {
	SchemaVersion int    `json:"schema_version"`
	Channel       string `json:"channel"`
	Current       string `json:"current_version"`
	Latest        string `json:"latest_version"`
	Commit        string `json:"latest_commit"`
	ArtifactSHA   string `json:"artifact_sha256"`
	Checked       string `json:"checked_at"`
	Attempt       string `json:"last_attempt_at"`
	Error         string `json:"last_error_code"`
}

type Release struct {
	Version, Commit, SHA256 string
}

var stableVersion = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var commitPattern = lazypattern.New(`^[a-fA-F0-9]{7,64}$`)
var digestPattern = lazypattern.New(`^[a-fA-F0-9]{64}$`)

func validVersion(value string) bool { return stableVersion.MatchString(strings.TrimSpace(value)) }

func greater(latest, current string) bool {
	a, b := strings.Split(strings.TrimSpace(latest), "."), strings.Split(strings.TrimSpace(current), ".")
	for i := 0; i < 3; i++ {
		x, _ := new(big.Int).SetString(a[i], 10)
		y, _ := new(big.Int).SetString(b[i], 10)
		if result := x.Cmp(y); result != 0 {
			return result > 0
		}
	}
	return false
}

func decode(raw []byte) (Payload, error) {
	var value Payload
	if len(raw) > MaxBytes || strictjson.DecodeFields(raw, &value, "schema_version", "channel", "current_version", "latest_version", "latest_commit", "artifact_sha256", "checked_at", "last_attempt_at", "last_error_code") != nil {
		return Payload{}, ErrInvalid
	}
	if value.SchemaVersion != 1 || value.Channel != "stable" || !validVersion(value.Current) || !validVersion(value.Latest) ||
		value.Commit != "" && !commitPattern.MatchString(value.Commit) || value.ArtifactSHA != "" && !digestPattern.MatchString(value.ArtifactSHA) ||
		value.Error != "" && value.Error != "network-failed" {
		return Payload{}, ErrInvalid
	}
	if _, err := time.Parse(time.RFC3339Nano, value.Attempt); err != nil {
		return Payload{}, ErrInvalid
	}
	if value.Checked != "" {
		if _, err := time.Parse(time.RFC3339Nano, value.Checked); err != nil {
			return Payload{}, ErrInvalid
		}
	}
	return value, nil
}

func project(value Payload, current string, now time.Time) Hint {
	result := Hint{Status: "fresh", Latest: strings.TrimSpace(value.Latest), Available: greater(value.Latest, current)}
	checked, _ := time.Parse(time.RFC3339Nano, value.Checked)
	if value.Error == "network-failed" || value.Checked == "" {
		result.Status = "network-failed"
	} else if now.Sub(checked) > TTL {
		result.Status = "stale"
	}
	return result
}

func absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) && !errors.Is(err, safeio.ErrFixedPending) &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// ReadAt creates no directories, locks, recovery records, or cache files. The
// legacy fallback is information only and is never an input to native writes.
func ReadAt(ctx context.Context, store *safeio.Store, current string, now time.Time) (Hint, error) {
	invalid := Hint{Status: "invalid"}
	if err := ctx.Err(); err != nil {
		return invalid, err
	}
	if store == nil || !validVersion(current) {
		return invalid, ErrInvalid
	}
	for _, path := range []string{Path, LegacyPath} {
		// Keep the home projection's bounded ordinary-file policy. Native
		// mutation separately requires a private retained input.
		raw, err := store.ReadFile(path, MaxBytes)
		if absent(err) {
			continue
		}
		if err != nil {
			return invalid, err
		}
		value, err := decode(raw)
		if err != nil {
			return invalid, err
		}
		return project(value, current, now), ctx.Err()
	}
	return Hint{Status: "missing"}, ctx.Err()
}
