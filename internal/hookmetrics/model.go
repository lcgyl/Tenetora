// Package hookmetrics stores bounded, typed native timing observations. Metrics
// are ordinary data, never execution authority; raw hook input/output is absent.
package hookmetrics

import (
	"time"
)

const Directory = ".tenetora/.cache/hook-timing/go-v1"
const Path = Directory + "/samples.json"
const Format = "tenetora-go-hook-metrics-v1"
const MaxSamples = 500
const MaxSummarySamples = 600 //100 cold/warm pairs across the three real events.

type Sample struct {
	Timestamp        time.Time         `json:"timestamp"`
	Platform         string            `json:"platform"`
	Mode             string            `json:"mode"`
	Origin           string            `json:"origin"`
	CacheState       string            `json:"cache_state"`
	Boundary         string            `json:"boundary"`
	DurationMS       float64           `json:"duration_ms"`
	ReturnCode       int               `json:"returncode"`
	SoftBudgetMS     float64           `json:"soft_budget_ms"`
	SourceSHA256     map[string]string `json:"source_sha256"`
	SourceUnchanged  bool              `json:"source_unchanged"`
	ProcessTreeClean *bool             `json:"process_tree_clean,omitempty"`
}

type Group struct {
	Platform       string  `json:"platform"`
	Mode           string  `json:"mode"`
	Origin         string  `json:"origin"`
	CacheState     string  `json:"cache_state"`
	Boundary       string  `json:"boundary"`
	Samples        int     `json:"samples"`
	P50MS          float64 `json:"p50_ms"`
	P95MS          float64 `json:"p95_ms"`
	Failed         int     `json:"failed"`
	OverSoftBudget int     `json:"over_soft_budget"`
	SmallSample    bool    `json:"small_sample"`
	QuantileMethod string  `json:"quantile_method"`
}

type Snapshot struct {
	Format            string   `json:"format"`
	Status            string   `json:"status"`
	WindowDays        int      `json:"window_days"`
	Samples           int      `json:"samples"`
	InvalidSamples    int      `json:"invalid_samples"`
	Summary           []Group  `json:"summary"`
	Failed            int      `json:"failed"`
	OverSoftBudget    int      `json:"over_soft_budget"`
	SmallSampleGroups int      `json:"small_sample_groups"`
	Limitations       []string `json:"limitations"`
}

type Mutation struct {
	Status             string `json:"status"`
	OperationCommitted bool   `json:"operation_committed"`
}
