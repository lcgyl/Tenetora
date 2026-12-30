// Package taskroute preserves the frozen heuristic advice contract. Routing
// does not execute commands, dispatch agents or grant any operation authority.
package taskroute

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Format = "tenetora-go-task-route-v1"

//go:embed lexicon.json
var lexiconBytes []byte

type lexicon struct {
	Baseline     string                     `json:"baseline"`
	SourceSHA256 string                     `json:"source_sha256"`
	Data         map[string]json.RawMessage `json:"data"`
	Patterns     map[string]string          `json:"patterns"`
}
type vocabulary struct {
	keywords map[string][]string
	lists    map[string][]string
	patterns map[string]*regexp.Regexp
}

var vocab vocabulary
var vocabOnce sync.Once
var vocabErr error

func vocabularyData() (vocabulary, error) {
	vocabOnce.Do(func() {
		var value lexicon
		if err := strictjson.DecodeFields(lexiconBytes, &value, "baseline", "source_sha256", "data", "patterns"); err != nil {
			vocabErr = err
			return
		}
		vocab = vocabulary{lists: map[string][]string{}, patterns: map[string]*regexp.Regexp{}}
		for key, raw := range value.Data {
			if key == "CONTEXT_KEYWORDS" {
				vocabErr = strictjson.Decode(raw, &vocab.keywords)
			} else {
				var list []string
				vocabErr = strictjson.Decode(raw, &list)
				vocab.lists[key] = list
			}
			if vocabErr != nil {
				return
			}
		}
		for key, pattern := range value.Patterns {
			if key == "FACTUAL_PREFIX_RE" {
				continue
			}
			var err error
			vocab.patterns[key], err = regexp.Compile("(?i)" + pattern)
			if err != nil {
				vocabErr = err
				return
			}
		}
		if len(vocab.keywords) != 9 || len(vocab.lists["CONTEXT_ORDER"]) != 9 || len(vocab.patterns) != 3 {
			vocabErr = errors.New("route vocabulary is incomplete")
		}
	})
	return vocab, vocabErr
}

type Reason struct {
	Context string `json:"context"`
	Matched string `json:"matched"`
}
type Planning struct {
	Recommendation string   `json:"recommendation"`
	Trigger        string   `json:"trigger"`
	Signals        []string `json:"signals"`
	Reasons        []string `json:"reasons"`
	Confidence     string   `json:"confidence"`
}
type Alignment struct {
	Recommendation string   `json:"recommendation"`
	RiskLevel      string   `json:"risk_level"`
	Reasons        []string `json:"reasons"`
	Confidence     string   `json:"confidence"`
}
type Choice struct {
	Recommendation string   `json:"recommendation"`
	Signals        []string `json:"signals"`
	Transport      string   `json:"transport"`
	Format         string   `json:"format"`
	Reason         string   `json:"reason"`
}
type Role struct {
	Role                           string   `json:"role"`
	Reason                         string   `json:"reason"`
	RecordingCommand               string   `json:"recording_command"`
	ResolutionOrder                []string `json:"resolution_order"`
	BuiltinIsolationAllowed        []string `json:"builtin_isolation_allowed"`
	RenderPromptCommand            string   `json:"render_prompt_command"`
	RecordingCommandWithResolution string   `json:"recording_command_with_resolution"`
	Trigger                        string   `json:"trigger"`
}
type DecisionBasis struct {
	Risk                 []string `json:"risk"`
	InvestigationBreadth []string `json:"investigation_breadth"`
	ParallelValue        []string `json:"parallel_value"`
}
type Delegation struct {
	Recommendation      string        `json:"recommendation"`
	Roles               []Role        `json:"roles"`
	Basis               DecisionBasis `json:"decision_basis"`
	ParallelRecommended bool          `json:"parallel_recommended"`
	ResolutionOrder     []string      `json:"resolution_order"`
	ResolutionPolicy    string        `json:"resolution_policy"`
	SpawnsAgents        bool          `json:"spawns_agents"`
	Fallback            string        `json:"fallback"`
}
type Result struct {
	Format                string     `json:"format"`
	Version               int        `json:"version"`
	Status                string     `json:"status"`
	Message               string     `json:"message"`
	Contexts              []string   `json:"recommended_contexts"`
	Fallback              []string   `json:"fallback_contexts"`
	Confidence            string     `json:"confidence"`
	Reasons               []Reason   `json:"reasons"`
	Planning              Planning   `json:"planning"`
	Alignment             Alignment  `json:"alignment"`
	Choice                Choice     `json:"choice"`
	Delegation            Delegation `json:"delegation"`
	Commands              []string   `json:"commands"`
	AuthorizationEligible bool       `json:"authorization_eligible"`
}

func normalize(message string) string {
	return strings.Join(strings.FieldsFunc(cases.Fold().String(message), func(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }), " ")
}
func asciiBoundary(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-'
}
func hits(text string, keywords []string) []string {
	result := []string{}
	for _, keyword := range keywords {
		key := cases.Fold().String(keyword)
		chinese := false
		for _, r := range key {
			chinese = chinese || r >= 0x4e00 && r <= 0x9fff
		}
		found := false
		for start := 0; start <= len(text)-len(key); {
			index := strings.Index(text[start:], key)
			if index < 0 {
				break
			}
			index += start
			end := index + len(key)
			if chinese {
				found = true
				break
			}
			left, right := true, true
			if index > 0 {
				r, _ := utf8.DecodeLastRuneInString(text[:index])
				left = !asciiBoundary(r)
			}
			if end < len(text) {
				r, _ := utf8.DecodeRuneInString(text[end:])
				right = !asciiBoundary(r)
			}
			if left && right {
				found = true
				break
			}
			start = index + 1
		}
		if found {
			result = append(result, keyword)
		}
	}
	return result
}
func regexText(text string) string { return strings.ReplaceAll(text, "ı", "i") }
func regexOriginalMatch(pattern *regexp.Regexp, text string) string {
	mapped := regexText(text)
	indices := pattern.FindStringIndex(mapped)
	if indices == nil {
		return ""
	}
	// The classification substitution preserves rune count but can change
	// UTF8 byte width. Return the original normalized match, as Python does.
	start, end := utf8.RuneCountInString(mapped[:indices[0]]), utf8.RuneCountInString(mapped[:indices[1]])
	return string([]rune(text)[start:end])
}
func factual(text string) bool {
	for _, prefix := range []string{"解释", "说明", "查看", "查询", "告诉我", "是什么", "为什么"} {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	classified := regexText(text)
	runes := []rune(text)
	for _, prefix := range []string{"what", "why", "explain", "show"} {
		if !strings.HasPrefix(classified, prefix) {
			continue
		}
		if len(runes) == len(prefix) {
			return true
		}
		r := runes[len(prefix)]
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsNumber(r) {
			return true
		}
	}
	return false
}
func take(values []string, n int) []string {
	if len(values) > n {
		return values[:n]
	}
	return values
}
func allIn(values, known []string) bool {
	for _, value := range values {
		if !slices.Contains(known, value) {
			return false
		}
	}
	return true
}
func planning(text string, v vocabulary) Planning {
	mode := hits(text, v.lists["PLAN_MODE_KEYWORDS"])
	boundaries := hits(text, v.lists["COMPLEX_BOUNDARY_KEYWORDS"])
	delivery := hits(text, v.lists["COMPLEX_DELIVERY_KEYWORDS"])
	explicit := hits(text, v.keywords["planning"])
	approved := v.patterns["COMPLETE_PLAN_RE"].MatchString(regexText(text)) && !v.patterns["UNRESOLVED_DECISION_RE"].MatchString(regexText(text))
	value := Planning{Recommendation: "default", Signals: []string{}, Reasons: []string{}, Confidence: "heuristic"}
	switch {
	case len(mode) > 0:
		value.Trigger = "plan-mode"
		value.Signals = mode
		value.Reasons = []string{"Plan mode is active or explicitly requested"}
	case len(explicit) > 0 && !(approved && len(explicit) == 1):
		value.Trigger = "explicit-planning"
		value.Signals = explicit
		value.Reasons = []string{"the request explicitly asks for planning or decomposition"}
	case len(boundaries) >= 2 || len(delivery) > 0:
		value.Trigger = "complex-or-large-task"
		value.Signals = append(take(boundaries, 4), take(delivery, 3)...)
		value.Reasons = []string{"multiple delivery boundaries or stages require a frozen plan"}
	default:
		value.Recommendation = "not-needed"
		value.Trigger = "none"
		value.Reasons = []string{"no Plan mode or material complexity signal detected"}
	}
	return value
}
func alignment(text string, v vocabulary) Alignment {
	explicit := hits(text, v.lists["EXPLICIT_ALIGNMENT_PHRASES"])
	risk := hits(text, v.lists["HIGH_RISK_KEYWORDS"])
	ambiguity := hits(text, v.lists["AMBIGUITY_KEYWORDS"])
	approved := regexOriginalMatch(v.patterns["COMPLETE_PLAN_RE"], text)
	unresolved := v.patterns["UNRESOLVED_DECISION_RE"].MatchString(regexText(text))
	mechanical := v.patterns["MECHANICAL_RE"].MatchString(regexText(text))
	value := Alignment{Recommendation: "not-needed", RiskLevel: "low", Reasons: []string{}, Confidence: "heuristic"}
	if len(risk) > 0 {
		value.RiskLevel = "high"
	} else if len(ambiguity) > 0 || len(explicit) > 0 {
		value.RiskLevel = "medium"
	}
	switch {
	case len(explicit) > 0:
		value.Recommendation = "required"
		value.Reasons = append(value.Reasons, "explicit alignment request: "+explicit[0])
	case approved != "" && !unresolved:
		value.Reasons = append(value.Reasons, "approved or complete plan signal: "+approved)
	case factual(text):
		value.Reasons = append(value.Reasons, "factual request; investigate directly")
	case mechanical:
		value.Reasons = append(value.Reasons, "narrow mechanical change")
	case len(risk) > 0 && len(ambiguity) > 0:
		value.Recommendation = "required"
		value.Reasons = append(value.Reasons, "high-risk engineering surface: "+strings.Join(take(risk, 3), ", "), "material decision ambiguity: "+strings.Join(take(ambiguity, 3), ", "))
	case len(risk) > 0:
		value.Recommendation = "recommended"
		value.Reasons = append(value.Reasons, "high-risk engineering surface: "+strings.Join(take(risk, 3), ", "))
	case len(ambiguity) >= 2:
		value.Recommendation = "recommended"
		value.Reasons = append(value.Reasons, "multiple ambiguity signals: "+strings.Join(take(ambiguity, 3), ", "))
	default:
		value.Reasons = append(value.Reasons, "no material alignment signal detected")
	}
	return value
}

var existingPlan = lazypattern.New(`按(?:既定|已确认的|已批准的)方案`)
var explicitChoice = lazypattern.New(`(?i)(?:让我|由我|请我).{0,8}(?:选|决定)|let me choose`)

func choice(text string, v vocabulary) Choice {
	signals := hits(text, v.lists["MATERIAL_CHOICE_KEYWORDS"])
	approved := v.patterns["COMPLETE_PLAN_RE"].MatchString(regexText(text)) || existingPlan.MatchString(text)
	unresolved := v.patterns["UNRESOLVED_DECISION_RE"].MatchString(regexText(text))
	explicit := explicitChoice.MatchString(regexText(text))
	value := Choice{Recommendation: "not-needed", Signals: []string{}, Transport: "direct-text", Format: "recommended-alternative-custom", Reason: "no unresolved material choice signal detected"}
	if len(signals) > 0 && !(approved && !unresolved && !explicit) && !(factual(text) && !unresolved && !explicit) {
		value.Recommendation = "ask-directly"
		value.Signals = take(signals, 4)
		value.Transport = "native-sync-when-available-otherwise-direct-text"
		value.Reason = "material choices are handled in every mode; queued follow-up input is not a fallback"
	}
	return value
}
func resolutionOrder() []string {
	return []string{"dedicated", "builtin-role-injection", "main-self-review"}
}
func role(name, reason, trigger, command string) Role {
	isolation := []string{"hard", "inherited", "prompt-only"}
	if name == "security-auditor" || name == "implementer" {
		isolation = []string{"hard", "inherited"}
	}
	return Role{Role: name, Reason: reason, Trigger: trigger, RecordingCommand: command, ResolutionOrder: resolutionOrder(), BuiltinIsolationAllowed: isolation, RenderPromptCommand: fmt.Sprintf("tenetora delegation --render-prompt --role %s --assignment \"<bounded assignment>\" --host-tool <tool> --host-agent <agent> --isolation-level <%s>", name, strings.Join(isolation, "|")), RecordingCommandWithResolution: command + " --resolution-mode <dedicated|builtin-role-injection> --host-tool <tool> --host-agent <agent> --isolation-level <" + strings.Join(isolation, "|") + ">"}
}
func delegation(text string, contexts []string, v vocabulary) Delegation {
	review := hits(text, v.lists["CODE_REVIEW_KEYWORDS"])
	scout := hits(text, v.lists["SCOUT_KEYWORDS"])
	parallel := hits(text, v.lists["PARALLEL_VALUE_KEYWORDS"])
	value := Delegation{Recommendation: "not-needed", Roles: []Role{}, Basis: DecisionBasis{Risk: []string{}, InvestigationBreadth: scout, ParallelValue: parallel}, ResolutionOrder: resolutionOrder(), ResolutionPolicy: "capability-based; platform names live in the runtime reference, not stable rules", Fallback: "main-agent self-review marked `未经独立审查`; do not retry indefinitely"}
	if slices.Contains(contexts, "commit") || len(review) > 0 {
		trigger, command := "code-review", "tenetora delegation --start --role code-reviewer --trigger code-review"
		if slices.Contains(contexts, "commit") {
			trigger, command = "commit", "tenetora delegation --review-start --trigger commit"
		}
		value.Roles = append(value.Roles, role("code-reviewer", "an independent correctness and regression perspective can reduce self-review bias", trigger, command))
	}
	if slices.Contains(contexts, "security") || slices.Contains(contexts, "external-input") {
		trigger := "security"
		if slices.Contains(contexts, "external-input") {
			trigger = "external-input"
		}
		value.Roles = append(value.Roles, role("security-auditor", "a bounded read-only security review can add semantic coverage after deterministic guards", trigger, "tenetora delegation --start --role security-auditor --trigger "+trigger))
	}
	if len(scout) > 0 {
		value.Roles = append(value.Roles, role("codebase-scout", "a bounded read-only investigation can isolate broad repository context", "architecture-investigation", "tenetora delegation --start --role codebase-scout --trigger architecture-investigation"))
	}
	for _, context := range []string{"commit", "security", "external-input"} {
		if slices.Contains(contexts, context) {
			value.Basis.Risk = append(value.Basis.Risk, context)
		}
	}
	if len(value.Roles) > 0 {
		value.Recommendation = "recommended"
	}
	value.ParallelRecommended = len(value.Roles) > 1 || len(parallel) > 0
	return value
}
func Build(message string) (Result, error) {
	value := Result{Format: Format, Version: 2, Status: "pass", Message: message, Confidence: "heuristic", Contexts: []string{}, Fallback: []string{"default"}, Reasons: []Reason{}, Commands: []string{}}
	if !utf8.ValidString(message) || len(message) > 1024*1024 {
		return value, errors.New("route message is invalid or exceeds size limit")
	}
	v, err := vocabularyData()
	if err != nil {
		return value, err
	}
	text := normalize(message)
	value.Planning = planning(text, v)
	for _, context := range v.lists["CONTEXT_ORDER"] {
		matched := hits(text, v.keywords[context])
		if context == "planning" && v.patterns["COMPLETE_PLAN_RE"].MatchString(regexText(text)) && !v.patterns["UNRESOLVED_DECISION_RE"].MatchString(regexText(text)) && len(matched) > 0 && allIn(matched, v.lists["GENERIC_PLANNING_KEYWORDS"]) {
			continue
		}
		if context == "change-impact" && v.patterns["MECHANICAL_RE"].MatchString(regexText(text)) && len(matched) > 0 && allIn(matched, v.lists["GENERIC_CHANGE_IMPACT_KEYWORDS"]) {
			continue
		}
		if len(matched) > 0 {
			value.Contexts = append(value.Contexts, context)
			value.Reasons = append(value.Reasons, Reason{context, matched[0]})
		}
	}
	if value.Planning.Recommendation == "default" && !slices.Contains(value.Contexts, "planning") {
		value.Contexts = append(value.Contexts, "planning")
		value.Reasons = append(value.Reasons, Reason{"planning", value.Planning.Signals[0]})
	}
	if len(value.Contexts) == 0 {
		value.Contexts = []string{"build", "test"}
		value.Reasons = append(value.Reasons, Reason{"build,test", "fallback: general code task"})
	}
	value.Alignment = alignment(text, v)
	value.Choice = choice(text, v)
	value.Delegation = delegation(text, value.Contexts, v)
	value.Commands = append(value.Commands, "tenetora rules --context "+strings.Join(value.Contexts, ","))
	if slices.Contains(value.Contexts, "change-impact") {
		value.Commands = append(value.Commands, "tenetora impact --status")
	}
	if value.Alignment.Recommendation == "required" || value.Alignment.Recommendation == "recommended" {
		value.Commands = append(value.Commands, "use tenetora-align")
	}
	if slices.Contains(value.Contexts, "commit") {
		value.Commands = append(value.Commands, "tenetora guard --action commit")
	}
	if slices.Contains(value.Contexts, "external-input") {
		value.Commands = append(value.Commands, "tenetora guard --action external-input --file <untrusted-file>")
	}
	if slices.Contains(value.Contexts, "harness") {
		value.Commands = append(value.Commands, "tenetora guard --action rules")
	}
	value.Commands = append(value.Commands, `tenetora guard --action claim --verification-command "<full-command>" --verification-status passed`)
	return value, nil
}
func Load(ctx context.Context, root, message string, record bool) (Result, error) {
	value, err := Build(message)
	if err != nil {
		return value, err
	}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	kind, err := store.EntryKind(".tenetora")
	if errors.Is(err, fs.ErrNotExist) || err == nil && !kind.IsDir() {
		return value, errors.New("project governance is missing")
	}
	if err != nil {
		return value, err
	}
	if record {
		if err := stateformat.Ensure(store); err != nil {
			return value, err
		}
		roles := []string{}
		for _, role := range value.Delegation.Roles {
			roles = append(roles, role.Role)
		}
		metadata, _ := json.Marshal(map[string]any{"status": value.Status, "recommended_contexts": value.Contexts, "fallback_contexts": value.Fallback, "planning": value.Planning, "alignment": value.Alignment, "choice": value.Choice, "delegation": map[string]any{"recommendation": value.Delegation.Recommendation, "roles": roles, "parallel_recommended": value.Delegation.ParallelRecommended, "resolution_order": value.Delegation.ResolutionOrder, "spawns_agents": false}, "source": "tenetora route", "attribution": "component-advice-not-user-approval"})
		if _, err := history.Append(ctx, store, "task-router", "", "route", metadata); err != nil {
			return value, err
		}
	}
	return value, ctx.Err()
}
