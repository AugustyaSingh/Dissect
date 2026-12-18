package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"dissect/internal/model"
	rulesdata "dissect/rules"
)

var defaultRulesYAML = rulesdata.DefaultYAML

type MatchCond struct {
	ImportsAll          []string
	ImportsAny          []string
	StringsAny          []string
	SectionEntropyAbove float64
	HasEntropyAbove     bool
	SectionFlags        string
	PackerIs            string
}

type Rule struct {
	ID       string
	Title    string
	Category string
	Attack   string
	Severity model.Severity
	Weight   int
	Match    MatchCond
}

// LoadDefault parses the embedded default ruleset.
func LoadDefault() ([]Rule, error) {
	return ParseYAML(defaultRulesYAML)
}

// LoadDir loads all .yml/.yaml files from dir, falling back to embedded defaults if dir does not exist.
func LoadDir(dir string) ([]Rule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return LoadDefault()
	}
	var all []Rule
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		rs, err := LoadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		all = append(all, rs...)
	}
	if len(all) == 0 {
		return LoadDefault()
	}
	return all, nil
}

func LoadFile(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rule file %s: %w", path, err)
	}
	rs, err := ParseYAML(data)
	if err != nil {
		return nil, fmt.Errorf("parse rule file %s: %w", path, err)
	}
	return rs, nil
}

// ParseYAML parses Dissect's rule YAML schema without external dependencies.
func ParseYAML(data []byte) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var rules []Rule
	var cur *Rule
	inMatch := false
	listKey := ""

	flush := func() {
		if cur != nil && cur.ID != "" {
			if cur.Severity == "" {
				cur.Severity = model.SeverityMedium
			}
			if cur.Category == "" {
				cur.Category = "capability"
			}
			rules = append(rules, *cur)
		}
		cur = nil
		inMatch = false
		listKey = ""
	}

	for lineNum, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))

		if indent == 0 && strings.HasPrefix(trimmed, "- ") {
			flush()
			cur = &Rule{}
			kv := strings.TrimSpace(trimmed[2:])
			if k, v, ok := splitKV(kv); ok {
				if err := setRuleField(cur, k, v); err != nil {
					return nil, fmt.Errorf("line %d: %w", lineNum+1, err)
				}
			}
			continue
		}
		if cur == nil {
			continue
		}

		if strings.HasPrefix(trimmed, "- ") && inMatch && listKey != "" {
			val := unquote(strings.TrimSpace(trimmed[2:]))
			switch listKey {
			case "imports_all":
				cur.Match.ImportsAll = append(cur.Match.ImportsAll, val)
			case "imports_any":
				cur.Match.ImportsAny = append(cur.Match.ImportsAny, val)
			case "strings_any":
				cur.Match.StringsAny = append(cur.Match.StringsAny, val)
			}
			continue
		}

		k, v, ok := splitKV(trimmed)
		if !ok {
			return nil, fmt.Errorf("line %d: invalid syntax %q", lineNum+1, trimmed)
		}
		if indent <= 2 {
			inMatch = false
			listKey = ""
			if k == "match" {
				inMatch = true
				continue
			}
			if err := setRuleField(cur, k, v); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum+1, err)
			}
			continue
		}
		if inMatch {
			switch k {
			case "imports_all", "imports_any", "strings_any":
				listKey = k
			case "section_entropy_above":
				listKey = ""
				f, err := strconv.ParseFloat(unquote(v), 64)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid float %q", lineNum+1, v)
				}
				cur.Match.SectionEntropyAbove = f
				cur.Match.HasEntropyAbove = true
			case "section_flags":
				listKey = ""
				cur.Match.SectionFlags = strings.ToUpper(unquote(v))
			case "packer_is":
				listKey = ""
				cur.Match.PackerIs = unquote(v)
			}
		}
	}
	flush()
	return rules, nil
}

func setRuleField(r *Rule, k, v string) error {
	val := unquote(v)
	switch k {
	case "id":
		r.ID = val
	case "title":
		r.Title = val
	case "category":
		r.Category = val
	case "attack":
		r.Attack = val
	case "severity":
		r.Severity = model.Severity(strings.ToLower(val))
	case "weight":
		w, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid weight %q", val)
		}
		r.Weight = w
	}
	return nil
}

func splitKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}

// Evaluate runs all rules against rep and returns matched findings.
func Evaluate(rules []Rule, rep *model.Report) []model.Finding {
	impSet := make(map[string]bool, len(rep.Imports))
	for _, imp := range rep.Imports {
		name := strings.ToLower(imp.Name)
		impSet[name] = true
		// Allow matching A/W variants by base name (e.g. SetWindowsHookEx matches SetWindowsHookExW)
		if len(name) > 4 && (strings.HasSuffix(name, "a") || strings.HasSuffix(name, "w")) {
			impSet[name[:len(name)-1]] = true
		}
	}

	var findings []model.Finding
	for _, r := range rules {
		ev, off, sec, ok := matchRule(r.Match, impSet, rep)
		if !ok {
			continue
		}
		findings = append(findings, model.Finding{
			ID:       r.ID,
			Title:    r.Title,
			Category: r.Category,
			Attack:   r.Attack,
			Severity: r.Severity,
			Weight:   r.Weight,
			Offset:   off,
			Section:  sec,
			Evidence: ev,
		})
	}
	return findings
}

func matchRule(m MatchCond, impSet map[string]bool, rep *model.Report) (string, string, string, bool) {
	hasCond := false
	var ev []string
	var off, sec string

	if len(m.ImportsAll) > 0 {
		hasCond = true
		for _, want := range m.ImportsAll {
			if !impSet[strings.ToLower(want)] {
				return "", "", "", false
			}
		}
		ev = append(ev, "imports: "+strings.Join(m.ImportsAll, " + "))
	}

	if len(m.ImportsAny) > 0 {
		hasCond = true
		var hit []string
		for _, want := range m.ImportsAny {
			if impSet[strings.ToLower(want)] {
				hit = append(hit, want)
			}
		}
		if len(hit) == 0 {
			return "", "", "", false
		}
		ev = append(ev, "imports: "+strings.Join(hit, ", "))
	}

	if len(m.StringsAny) > 0 {
		hasCond = true
		matched := false
		for _, s := range rep.Strings {
			low := strings.ToLower(s.Value)
			for _, want := range m.StringsAny {
				if strings.Contains(low, strings.ToLower(want)) {
					ev = append(ev, fmt.Sprintf("string: %q", want))
					off = fmt.Sprintf("0x%x", s.Offset)
					sec = s.Section
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return "", "", "", false
		}
	}

	if m.PackerIs != "" {
		hasCond = true
		matched := false
		for _, p := range rep.Packers {
			if strings.EqualFold(p, m.PackerIs) {
				matched = true
				ev = append(ev, "packer: "+p)
				break
			}
		}
		if !matched {
			return "", "", "", false
		}
	}

	if m.HasEntropyAbove || m.SectionFlags != "" {
		hasCond = true
		matched := false
		for _, s := range rep.Sections {
			okEnt := !m.HasEntropyAbove || s.Entropy >= m.SectionEntropyAbove
			okFlg := m.SectionFlags == "" || s.Permissions == m.SectionFlags
			if okEnt && okFlg {
				matched = true
				sec = s.Name
				off = fmt.Sprintf("0x%x", s.RawOffset)
				ev = append(ev, fmt.Sprintf("section %s (%s, entropy %.2f)", s.Name, s.Permissions, s.Entropy))
				break
			}
		}
		if !matched {
			return "", "", "", false
		}
	}

	if !hasCond {
		return "", "", "", false
	}
	return strings.Join(ev, "; "), off, sec, true
}
