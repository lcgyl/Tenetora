// Package runtimeobservation stores bounded ordinary runtime facts. A record
// never grants installation, host trust, dispatch or governance authority.
package runtimeobservation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora"
)

var ErrInput = errors.New("invalid observation input")
var ErrProject = errors.New("observation project is unavailable or unsafe")

const Format = "tenetora-go-runtime-observation-v1"
const MaxBytes = 32768
const DefaultDirectory = "state/go-v1/runtime-observations"

type Options struct {
	Home         string
	Directory    string // Explicit observation-only override; never a runtime home.
	Root         string
	Now          time.Time
	BeforeCommit func(context.Context) error
}
type Source struct {
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	Version     string `json:"version"`
}
type Input struct {
	Platform, Event                                       string
	SessionID, DispatchID, ChildID, OwnerID, ContinuityID string
	DispatchEvent, Reason                                 string
	Source                                                Source
}
type Session struct {
	SessionHash      string `json:"session_hash"`
	ContinuityHash   string `json:"continuity_hash"`
	AttemptHash      string `json:"attempt_hash"`
	LastEvent        string `json:"last_event"`
	ObservedAt       string `json:"observed_at"`
	DispatchObserved bool   `json:"dispatch_observed"`
}
type Dispatch struct {
	Event          string `json:"event"`
	DispatchHash   string `json:"dispatch_hash"`
	ChildHash      string `json:"child_hash"`
	OwnerHash      string `json:"owner_hash"`
	SessionHash    string `json:"session_hash"`
	ContinuityHash string `json:"continuity_hash"`
	Reason         string `json:"reason"`
	ObservedAt     string `json:"observed_at"`
}
type Document struct {
	Format             string    `json:"format"`
	SchemaVersion      int       `json:"schema_version"`
	StorageFingerprint string    `json:"storage_fingerprint"`
	ProjectHash        string    `json:"project_hash"`
	Platform           string    `json:"platform"`
	Revision           uint64    `json:"revision"`
	Source             Source    `json:"source"`
	Event              string    `json:"event"`
	ObservedAt         string    `json:"observed_at"`
	CurrentSession     Session   `json:"current_session"`
	LastDispatch       *Dispatch `json:"last_dispatch_observation"`
}
type Result struct {
	Status             string   `json:"status"`
	OperationCommitted bool     `json:"operation_committed"`
	Observation        Document `json:"observation"`
}
type View struct {
	Status, Version, SourceFingerprint, ObservedAt string
	CurrentSession                                 bool
	DispatchStatus                                 string
}

var hashPattern = lazypattern.New(`^[a-f0-9]{64}$`)
var metadataPattern = lazypattern.New(`^[A-Za-z0-9_.:+-]{1,128}$`)
var reasonPattern = lazypattern.New(`^[a-z][a-z0-9_-]{0,63}$`)

func fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func Hash(value string) string {
	if value == "" {
		return ""
	}
	return fingerprint(value)
}
func Platform(value string) bool {
	_, names, err := tenetora.PlatformResource()
	if err != nil {
		return false
	}
	for _, name := range names {
		if value == name {
			return true
		}
	}
	return false
}
func validDispatch(value string) bool {
	return value == "start" || value == "completed" || value == "failed" || value == "unavailable"
}
func validEvent(value string) bool {
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 64 {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func normalized(in Input) (Input, error) {
	in.Platform = strings.ToLower(strings.TrimSpace(in.Platform))
	if !Platform(in.Platform) {
		return in, errors.New("unsupported observation platform")
	}
	if in.Event == "" {
		in.Event = "plugin-apply"
	}
	if !utf8.ValidString(in.Event) || len(in.Event) > 4096 {
		return in, errors.New("invalid observation event")
	}
	runes := []rune(in.Event)
	if len(runes) > 64 {
		in.Event = string(runes[:64])
	}
	if !validEvent(in.Event) {
		return in, errors.New("invalid observation event")
	}
	for _, value := range []string{in.SessionID, in.DispatchID, in.ChildID, in.OwnerID, in.ContinuityID} {
		if len(value) > 4096 || !utf8.ValidString(value) {
			return in, errors.New("invalid opaque observation identity")
		}
	}
	if in.DispatchEvent != "" && !validDispatch(in.DispatchEvent) {
		return in, errors.New("invalid dispatch observation event")
	}
	if in.Reason != "" && (in.DispatchEvent != "unavailable" || !reasonPattern.MatchString(in.Reason)) {
		return in, errors.New("unavailable reason must be a bounded safe code")
	}
	if !hashPattern.MatchString(in.Source.Fingerprint) || !metadataPattern.MatchString(in.Source.Version) || (in.Source.Kind != "go-cli" && in.Source.Kind != "native-hook" && in.Source.Kind != "native-plugin") {
		return in, errors.New("invalid observation source")
	}
	return in, nil
}
func clock(options Options) time.Time {
	if options.Now.IsZero() {
		return time.Now().UTC()
	}
	return options.Now.UTC()
}
func hashOrEmpty(value string) bool { return value == "" || hashPattern.MatchString(value) }
func validate(d Document, s *selection) error {
	if d.Format != Format || d.SchemaVersion != 1 || d.StorageFingerprint != s.storageFingerprint() || d.ProjectHash != s.projectHash || d.Platform != s.platform || d.Revision == 0 {
		return errors.New("invalid observation namespace or schema")
	}
	in := Input{Platform: d.Platform, Event: d.Event, Source: d.Source}
	if _, err := normalized(in); err != nil {
		return err
	}
	at, err := time.Parse(time.RFC3339Nano, d.ObservedAt)
	if err != nil || at.IsZero() {
		return errors.New("invalid observation timestamp")
	}
	c := d.CurrentSession
	if !hashOrEmpty(c.SessionHash) || !hashOrEmpty(c.ContinuityHash) || !hashOrEmpty(c.AttemptHash) || !validEvent(c.LastEvent) || c.ObservedAt != d.ObservedAt || c.LastEvent != d.Event {
		return errors.New("invalid observation session")
	}
	if c.DispatchObserved && c.SessionHash == "" {
		return errors.New("dispatch observation requires a session binding")
	}
	if dispatch := d.LastDispatch; dispatch != nil {
		if !validDispatch(dispatch.Event) || !hashOrEmpty(dispatch.DispatchHash) || !hashOrEmpty(dispatch.ChildHash) || !hashOrEmpty(dispatch.OwnerHash) || !hashOrEmpty(dispatch.SessionHash) || !hashOrEmpty(dispatch.ContinuityHash) || dispatch.Reason != "" && (dispatch.Event != "unavailable" || !reasonPattern.MatchString(dispatch.Reason)) {
			return errors.New("invalid dispatch observation")
		}
		if t, e := time.Parse(time.RFC3339Nano, dispatch.ObservedAt); e != nil || t.After(at) {
			return errors.New("invalid dispatch observation timestamp")
		}
	}
	if c.DispatchObserved && (d.LastDispatch == nil || d.LastDispatch.SessionHash != c.SessionHash || d.LastDispatch.Event == "unavailable") {
		return errors.New("invalid current dispatch binding")
	}
	return nil
}
