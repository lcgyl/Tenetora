package crossimpact

import (
	"context"
	"sort"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func normalizeCommands(raw any, consumers []string) ([]Command, []string) {
	result := []Command{}
	problems := []string{}
	seen := map[Command]bool{}
	covered := map[string]bool{}
	items, ok := raw.([]any)
	if !ok {
		return result, []string{"consumer-verification-missing"}
	}
	if len(items) > 1024 {
		return result, []string{"consumer-verification-budget-exceeded"}
	}
	for _, item := range items {
		value := object(item)
		if value == nil {
			problems = append(problems, "consumer-verification-invalid")
			continue
		}
		name := text(value["module"])
		if !has(consumers, name) {
			problems = append(problems, "consumer-verification-module-invalid")
			continue
		}
		command, valid := publicText(value["command"])
		if !valid {
			problems = append(problems, "consumer-verification-invalid")
			continue
		}
		row := Command{Module: name, Command: command}
		if seen[row] {
			problems = append(problems, "consumer-verification-duplicate")
			continue
		}
		seen[row], covered[name] = true, true
		result = append(result, row)
	}
	if len(result) == 0 || len(covered) != len(consumers) {
		problems = append(problems, "consumer-verification-missing")
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Module != result[j].Module {
			return result[i].Module < result[j].Module
		}
		return result[i].Command < result[j].Command
	})
	return result, unique(problems)
}
func validateRelation(r *reader, raw any, modules map[string]map[string]any) Relation {
	row := Relation{Consumers: []string{}, Evidence: []Evidence{}, Commands: []Command{}, Problems: []string{}, Confidence: "unknown", Status: "unknown", EvidenceStatus: "pass", VerificationStatus: "pass"}
	value := object(raw)
	if value == nil {
		row.Problems = append(row.Problems, "relationship-invalid")
		row.EvidenceStatus = "fail"
		return row
	}
	row.ID = text(value["id"])
	if !relationID.MatchString(row.ID) {
		row.ID = ""
		row.Problems = append(row.Problems, "relationship-id-invalid")
	}
	row.Producer = text(value["producer"])
	if modules[row.Producer] == nil {
		row.Problems = append(row.Problems, "producer-module-missing")
	}
	consumers, ok := value["consumers"].([]any)
	if !ok || len(consumers) == 0 || len(consumers) > 128 {
		row.Problems = append(row.Problems, "consumer-module-missing")
	} else {
		for _, rawConsumer := range consumers {
			consumer := text(rawConsumer)
			switch {
			case modules[consumer] == nil:
				row.Problems = append(row.Problems, "consumer-module-missing")
			case consumer == row.Producer:
				row.Problems = append(row.Problems, "relationship-self-reference")
			case !has(row.Consumers, consumer):
				row.Consumers = append(row.Consumers, consumer)
			}
		}
		if len(row.Consumers) != len(consumers) {
			row.Problems = append(row.Problems, "consumer-module-duplicate")
		}
	}
	sort.Strings(row.Consumers)
	contract, valid := publicText(value["contract"])
	row.Contract = contract
	if !valid {
		row.Problems = append(row.Problems, "relationship-contract-invalid")
	}
	row.Confidence = text(value["confidence"])
	if !has([]string{"explicit", "audited", "unknown"}, row.Confidence) {
		row.Confidence = "unknown"
		row.Problems = append(row.Problems, "relationship-confidence-invalid")
	}
	row.Status = text(value["status"])
	if !has([]string{"active", "unknown", "retired"}, row.Status) {
		row.Status = "unknown"
		row.Problems = append(row.Problems, "relationship-status-invalid")
	}
	evidence, ok := value["evidence"].([]any)
	if !ok || len(evidence) == 0 || len(evidence) > 128 {
		row.Problems = append(row.Problems, "relationship-evidence-missing")
	} else {
		for _, item := range evidence {
			entry := object(item)
			e := Evidence{Kind: text(entry["kind"]), Locator: text(entry["locator"])}
			if rawLocator, exists := entry["locator"]; exists && rawLocator != nil {
				if _, ok := publicText(rawLocator); !ok || absoluteLocator(e.Locator) {
					row.Problems = append(row.Problems, "relationship-evidence-locator-invalid")
					e.Locator = "<redacted>"
				}
			}
			switch e.Kind {
			case "claim":
				e.Reference = text(entry["ref"])
				if !annotation.MatchString(e.Reference) {
					row.Problems = append(row.Problems, "relationship-evidence-reference-invalid")
					e.Reference = "<invalid>"
				}
			case "source", "document", "test":
				e.Path = relative(entry["path"])
				if e.Path == "" {
					row.Problems = append(row.Problems, "relationship-evidence-path-invalid")
				} else if problem := r.file(e.Path); problem != "" {
					row.Problems = append(row.Problems, problem)
				}
			default:
				row.Problems = append(row.Problems, "relationship-evidence-kind-invalid")
				e.Kind = "<invalid>"
			}
			row.Evidence = append(row.Evidence, e)
		}
	}
	if row.Status == "active" {
		if row.Confidence == "unknown" {
			row.Problems = append(row.Problems, "active-relationship-confidence-unknown")
		}
		commands, problems := normalizeCommands(value["verification_commands"], row.Consumers)
		row.Commands = commands
		row.Problems = append(row.Problems, problems...)
		if len(problems) > 0 {
			row.VerificationStatus = "fail"
		}
	}
	for _, name := range append([]string{row.Producer}, row.Consumers...) {
		module := modules[name]
		if module == nil {
			continue
		}
		path := relative(module["evidence"])
		if path == "" {
			row.Problems = append(row.Problems, "module-evidence-reference-invalid")
			continue
		}
		meta, code := r.json(path)
		if code != "" {
			row.Problems = append(row.Problems, code)
		} else if text(meta["module"]) != name {
			row.Problems = append(row.Problems, "module-evidence-module-mismatch")
		}
	}
	row.Problems = unique(row.Problems)
	if len(row.Problems) > 0 {
		row.EvidenceStatus = "fail"
	}
	return row
}

func Check(ctx context.Context, root string) (Result, error) { return check(ctx, root, nil) }
func check(ctx context.Context, root string, beforeFinal func() error) (Result, error) {
	value := fresh()
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	r := &reader{store: store, hashes: map[string]string{}, regular: map[string]bool{}}
	index, code := r.json(IndexPath)
	if code != "" {
		value.Status, value.Code = "fail", "cross-module-evidence-invalid"
		value.Codes = []string{"module-index-" + code}
		value.Problems = value.Codes
		return value, nil
	}
	rawModules, ok := index["modules"].([]any)
	if !ok || len(rawModules) > 128 {
		value.Status, value.Code = "fail", "cross-module-evidence-invalid"
		value.Codes = []string{"module-index-invalid"}
		value.Problems = value.Codes
		return value, nil
	}
	modules := map[string]map[string]any{}
	for _, raw := range rawModules {
		item := object(raw)
		if item == nil {
			value.Problems = append(value.Problems, "module-entry-invalid")
			continue
		}
		name := text(item["module"])
		if !moduleName.MatchString(name) {
			value.Problems = append(value.Problems, "module-name-invalid")
			continue
		}
		if modules[name] != nil {
			value.Problems = append(value.Problems, "module-name-duplicate")
			continue
		}
		modules[name] = item
		value.Modules = append(value.Modules, name)
	}
	sort.Strings(value.Modules)
	rawRelations := []any{}
	if index["relationships"] != nil {
		if items, ok := index["relationships"].([]any); ok && len(items) <= 1024 {
			rawRelations = items
		} else {
			value.Problems = append(value.Problems, "relationships-invalid")
		}
	}
	seen := map[string]bool{}
	for _, raw := range rawRelations {
		if err := ctx.Err(); err != nil {
			return value, err
		}
		row := validateRelation(r, raw, modules)
		if row.ID != "" && seen[row.ID] {
			row.Problems = unique(append(row.Problems, "relationship-id-duplicate"))
			row.EvidenceStatus, row.VerificationStatus = "fail", "fail"
		}
		if row.ID != "" {
			seen[row.ID] = true
		}
		value.Relations = append(value.Relations, row)
	}
	pairs := map[string]map[string]bool{}
	for _, row := range value.Relations {
		if row.Status != "active" || len(row.Problems) > 0 {
			continue
		}
		for _, consumer := range row.Consumers {
			key := row.Producer + "\x00" + consumer
			if pairs[key] == nil {
				pairs[key] = map[string]bool{}
			}
			pairs[key][row.Contract] = true
		}
	}
	active := map[string]bool{}
	for i := range value.Relations {
		row := &value.Relations[i]
		if row.Status == "active" && len(row.Problems) == 0 {
			for _, consumer := range row.Consumers {
				if len(pairs[row.Producer+"\x00"+consumer]) > 1 {
					row.Problems = unique(append(row.Problems, "relationship-conflict"))
					row.EvidenceStatus, row.VerificationStatus = "fail", "fail"
				}
			}
		}
		value.Problems = append(value.Problems, row.Problems...)
		if row.Status != "active" || len(row.Problems) > 0 {
			continue
		}
		active[row.Producer] = true
		for _, consumer := range row.Consumers {
			active[consumer] = true
			commands := []string{}
			for _, command := range row.Commands {
				if command.Module == consumer {
					commands = append(commands, command.Command)
				}
			}
			value.Matrix = append(value.Matrix, Matrix{RelationID: row.ID, Producer: row.Producer, Module: consumer, Commands: commands})
		}
	}
	sort.Slice(value.Relations, func(i, j int) bool { return value.Relations[i].ID < value.Relations[j].ID })
	sortMatrix(value.Matrix)
	for _, name := range value.Modules {
		if !active[name] {
			value.UnknownModules = append(value.UnknownModules, name)
		}
	}
	if len(value.UnknownModules) == 0 && len(value.Modules) > 0 && len(value.Relations) > 0 {
		value.Coverage = "complete"
	}
	value.Problems = unique(value.Problems)
	value.Codes = value.Problems
	if len(value.Problems) > 0 {
		value.Status, value.Code = "fail", "cross-module-evidence-invalid"
	}
	if beforeFinal != nil {
		if err := beforeFinal(); err != nil {
			return value, err
		}
	}
	if err := r.fence(ctx); err != nil {
		return value, err
	}
	return value, ctx.Err()
}
func sortMatrix(rows []Matrix) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Module != rows[j].Module {
			return rows[i].Module < rows[j].Module
		}
		return rows[i].RelationID < rows[j].RelationID
	})
}
func Analyze(ctx context.Context, root string, producers, changed []string) (Result, error) {
	if len(producers) == 0 || len(changed) == 0 {
		value := fresh()
		value.Status, value.Code = "fail", "cross-impact-invalid"
		value.Producers = unique(producers)
		code := "producer-required"
		if len(producers) > 0 {
			code = "changed-file-required"
		}
		value.Codes, value.Problems = []string{code}, []string{code}
		return value, ctx.Err()
	}
	value, err := Check(ctx, root)
	if err != nil {
		return value, err
	}
	value.Producers = unique(producers)
	if value.Status != "pass" {
		value.Code = "cross-impact-invalid"
		return value, nil
	}
	if len(producers) == 0 {
		value.Problems = append(value.Problems, "producer-required")
	}
	if len(changed) == 0 {
		value.Problems = append(value.Problems, "changed-file-required")
	}
	for _, raw := range changed {
		path := relative(raw)
		if path == "" {
			value.Problems = append(value.Problems, "changed-file-path-invalid")
		} else {
			value.Changed = append(value.Changed, path)
		}
	}
	value.Changed = unique(value.Changed)
	selectedMatrix := []Matrix{}
	for _, producer := range value.Producers {
		if !has(value.Modules, producer) {
			value.Problems = append(value.Problems, "producer-module-missing")
		}
		found := false
		for _, row := range value.Matrix {
			if row.Producer == producer {
				found = true
				selectedMatrix = append(selectedMatrix, row)
				value.Affected = append(value.Affected, row.Module)
			}
		}
		if !found {
			value.UnknownProducers = append(value.UnknownProducers, producer)
		}
	}
	value.Matrix = selectedMatrix
	sortMatrix(value.Matrix)
	value.Affected = unique(value.Affected)
	value.Problems = unique(value.Problems)
	value.Codes = value.Problems
	switch {
	case len(value.Problems) > 0:
		value.Status, value.Code = "fail", "cross-impact-invalid"
	case len(value.UnknownProducers) > 0:
		value.Status, value.Code = "unknown", "cross-impact-unknown"
	default:
		value.Status, value.Code = "pass", "cross-impact-complete"
	}
	return value, ctx.Err()
}
