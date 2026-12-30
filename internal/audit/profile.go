package audit

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/configaudit"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type Request struct {
	Profile string
	Module  string
	Now     time.Time
	Config  configaudit.Options
}

// Evaluation keeps the two original profiles distinct. Config audit has no
// engineering scores/strict threshold/trend; it reuses configaudit verbatim.
type Evaluation struct {
	Profile       string              `json:"profile"`
	Engineering   *Report             `json:"engineering,omitempty"`
	Configuration *configaudit.Report `json:"configuration,omitempty"`
}

func Evaluate(ctx context.Context, root string, request Request) (Evaluation, error) {
	if !utf8.ValidString(root) || strings.IndexFunc(root, unicode.IsControl) >= 0 {
		return Evaluation{}, errors.New("audit project root must be valid UTF-8 without control characters")
	}
	profile := request.Profile
	if profile == "" {
		profile = "engineering"
	}
	value := Evaluation{Profile: profile}
	switch profile {
	case "config":
		report, err := configaudit.Audit(ctx, root, request.Config)
		value.Configuration = &report
		return value, err
	case "engineering":
		store, err := safeio.Open(root)
		if err != nil {
			return value, errors.New("audit selected project root is unavailable")
		}
		defer store.Close()
		report, err := Audit(ctx, store, Options{Now: request.Now, Module: request.Module})
		value.Engineering = &report
		return value, err
	default:
		return value, errors.New("audit profile must be engineering or config")
	}
}
