// Package releaseevidence produces a stable artifact index. Declared platform
// results are not attested native tests and never authorize a release.
package releaseevidence

import (
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const Format = "tenetora-go-release-evidence-v1"
const MaxArtifactBytes = int64(512 * 1024 * 1024)

type Request struct {
	Root, Artifact, Output, WorkflowURL, ArtifactURL, Commit, VerifiedAt string
	Platforms                                                            []string
}
type Workflow struct {
	Status string `json:"status"`
	URL    string `json:"run_url"`
}
type Artifact struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}
type Platform struct {
	Status string `json:"status"`
}
type Platforms struct {
	Linux   Platform `json:"linux"`
	MacOS   Platform `json:"macos"`
	Windows Platform `json:"windows"`
}
type Index struct {
	Schema     int       `json:"schema_version"`
	Status     string    `json:"status"`
	Product    string    `json:"product"`
	Version    string    `json:"version"`
	Commit     string    `json:"commit"`
	Workflow   Workflow  `json:"workflow"`
	Artifact   Artifact  `json:"artifact"`
	Platforms  Platforms `json:"platforms"`
	VerifiedAt string    `json:"verified_at"`
}
type Result struct {
	Format                string `json:"format"`
	Status                string `json:"status"`
	Output                string `json:"output"`
	Version               string `json:"version"`
	SHA256                string `json:"sha256"`
	AuthorizationEligible bool   `json:"authorization_eligible"`
	Assurance             string `json:"assurance"`
}

var commitPattern = lazypattern.New(`^[0-9a-f]{40}$`)
var datePattern = lazypattern.New(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
var publicDenied = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

func PublicURL(raw string) error {
	if strings.TrimSpace(raw) != raw || raw == "" || textpolicy.Content(raw, 8192) != nil || strings.ContainsAny(raw, "\r\n\t\\") {
		return errors.New("release URL must be a public HTTPS URL")
	}
	value, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(value.Scheme, "https") || value.Host == "" || value.User != nil || value.Opaque != "" || value.Port() != "" && value.Port() != "443" {
		return errors.New("release URL must be public HTTPS without userinfo or custom port")
	}
	host := strings.TrimRight(strings.ToLower(value.Hostname()), ".")
	if host == "" || host == "localhost" || host == "localhost.localdomain" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.ContainsAny(host, " %\x00") {
		return errors.New("release URL must use a public hostname")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return errors.New("release URL must use a public address")
		}
		for _, prefix := range publicDenied {
			if prefix.Contains(ip) {
				return errors.New("release URL must use a public address")
			}
		}
	}
	return nil
}
func validate(request Request, now time.Time) error {
	if !commitPattern.MatchString(request.Commit) {
		return errors.New("commit must be a full lowercase40-character SHA-1")
	}
	date, err := time.Parse("2006-01-02", request.VerifiedAt)
	if !datePattern.MatchString(request.VerifiedAt) || err != nil || date.Year() < 1 || date.Format("2006-01-02") > now.UTC().Format("2006-01-02") {
		return errors.New("verified-at must be a real YYYY-MM-DD date, not in the future")
	}
	if err := PublicURL(request.WorkflowURL); err != nil {
		return err
	}
	if err := PublicURL(request.ArtifactURL); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, value := range request.Platforms {
		name, status, ok := strings.Cut(value, "=")
		if !ok || status != "passed" || seen[name] || name != "linux" && name != "macos" && name != "windows" {
			return errors.New("platform declarations require linux, macos and windows=passed exactly once")
		}
		seen[name] = true
	}
	if len(seen) != 3 {
		return errors.New("all three explicit platform declarations are required")
	}
	return nil
}
