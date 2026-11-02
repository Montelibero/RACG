package rules

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Op struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type Rule struct {
	ID     string
	OpType string

	// ExpiresAt, when set, limits a session-scoped rule's lifetime: phone
	// grants like "allow for one hour" (item 13) die with the TTL even if
	// the agent session itself is extended for a year.
	ExpiresAt *time.Time

	Cmd  *CmdRule
	Path *PathRule
}

// expired reports whether the rule's TTL has passed.
func (r Rule) expired(now time.Time) bool {
	return r.ExpiresAt != nil && now.After(*r.ExpiresAt)
}

// live filters out rules whose TTL has passed.
func live(rs []Rule, now time.Time) []Rule {
	out := rs[:0:0]
	for _, r := range rs {
		if !r.expired(now) {
			out = append(out, r)
		}
	}
	return out
}

type CmdRule struct {
	ArgvPrefix []string
	TailAny    bool
}

type PathRule struct {
	Exact  string
	Prefix string
	Glob   string
}

type Match struct {
	RuleID           string
	Source           string // "session" | "always"
	SegmentDecisions []SegmentDecision
}

type SegmentDecision struct {
	Argv        []string
	SourceText  string
	Source      string
	RuleID      string
	Allowed     bool
	Unsupported string
	Reason      string
}

type Explanation struct {
	Allowed  bool
	Segments []SegmentDecision
}

type Engine struct {
	mu           sync.Mutex
	always       []Rule
	sessionRules map[string][]Rule
}

func NewEngine() *Engine {
	return &Engine{sessionRules: map[string][]Rule{}}
}

func (e *Engine) AddAlways(r Rule) {
	e.mu.Lock()
	e.always = append(e.always, r)
	e.mu.Unlock()
}

func (e *Engine) AddSession(sessionID string, r Rule) {
	e.mu.Lock()
	e.sessionRules[sessionID] = append(e.sessionRules[sessionID], r)
	e.mu.Unlock()
}

func (e *Engine) ReplaceAlways(rs []Rule) {
	e.mu.Lock()
	e.always = append([]Rule(nil), rs...)
	e.mu.Unlock()
}

func (e *Engine) RemoveSessionRule(sessionID, ruleID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	rs := e.sessionRules[sessionID]
	for i, rule := range rs {
		if rule.ID != ruleID {
			continue
		}
		e.sessionRules[sessionID] = append(rs[:i], rs[i+1:]...)
		if len(e.sessionRules[sessionID]) == 0 {
			delete(e.sessionRules, sessionID)
		}
		return true
	}
	return false
}

// DropSession removes every in-memory rule of a session. It is used when the
// session is ended (for example, a denied renewal) so its grants cannot be
// revived by a later request.
func (e *Engine) DropSession(sessionID string) {
	e.mu.Lock()
	delete(e.sessionRules, sessionID)
	e.mu.Unlock()
}

func (e *Engine) SessionRulesSnapshot() map[string][]Rule {
	e.mu.Lock()
	defer e.mu.Unlock()

	out := make(map[string][]Rule, len(e.sessionRules))
	for sessionID, rs := range e.sessionRules {
		out[sessionID] = append([]Rule(nil), rs...)
	}
	return out
}

func (e *Engine) Match(sessionID string, op Op) (Match, bool) {
	e.mu.Lock()
	now := time.Now()
	sess := live(append([]Rule(nil), e.sessionRules[sessionID]...), now)
	always := live(append([]Rule(nil), e.always...), now)
	e.mu.Unlock()

	if op.Type == "cmd.run" {
		analysis := AnalyzeCommandOp(op)
		if analysis.Shell {
			if r, source, ok := matchExactCmdArgvRule(sess, always, analysis.OriginalArgv); ok {
				return Match{RuleID: r.ID, Source: source}, true
			}
		}
		if m, ok := matchAnalyzedCommand(sess, always, op); ok || len(m.SegmentDecisions) > 0 {
			return m, ok
		}
	}

	for _, r := range sess {
		if ruleMatches(r, op) {
			return Match{RuleID: r.ID, Source: "session"}, true
		}
	}
	for _, r := range always {
		if ruleMatches(r, op) {
			return Match{RuleID: r.ID, Source: "always"}, true
		}
	}
	return Match{}, false
}

func (e *Engine) Explain(sessionID string, op Op) Explanation {
	e.mu.Lock()
	now := time.Now()
	sess := live(append([]Rule(nil), e.sessionRules[sessionID]...), now)
	always := live(append([]Rule(nil), e.always...), now)
	e.mu.Unlock()

	if op.Type == "cmd.run" {
		analysis := AnalyzeCommandOp(op)
		if analysis.Shell {
			if r, source, ok := matchExactCmdArgvRule(sess, always, analysis.OriginalArgv); ok {
				return Explanation{Allowed: true, Segments: []SegmentDecision{{
					Argv:       append([]string(nil), analysis.OriginalArgv...),
					SourceText: strings.Join(analysis.OriginalArgv, " "),
					Source:     source,
					RuleID:     r.ID,
					Allowed:    true,
				}}}
			}
		}
		if m, ok := matchAnalyzedCommand(sess, always, op); ok || len(m.SegmentDecisions) > 0 {
			fillSegmentReasons(m.SegmentDecisions)
			return Explanation{Allowed: ok, Segments: m.SegmentDecisions}
		}
	}

	analysis := AnalyzeCommandOp(op)
	segments := make([]SegmentDecision, 0, len(analysis.Segments))
	for _, segment := range analysis.Segments {
		decision := SegmentDecision{Argv: append([]string(nil), segment.Argv...), SourceText: segment.Source, Unsupported: segment.Unsupported}
		if segment.Unsupported != "" {
			decision.Reason = segment.Unsupported
		} else if r, ok := matchCmdArgvRules(sess, segment.Argv); ok {
			decision.Allowed = true
			decision.Source = "session"
			decision.RuleID = r.ID
		} else if r, ok := matchCmdArgvRules(always, segment.Argv); ok {
			decision.Allowed = true
			decision.Source = "always"
			decision.RuleID = r.ID
		} else {
			decision.Reason = "no matching rule"
		}
		segments = append(segments, decision)
	}
	allowed := len(segments) > 0
	for _, segment := range segments {
		if !segment.Allowed {
			allowed = false
			break
		}
	}
	return Explanation{Allowed: allowed, Segments: segments}
}

func fillSegmentReasons(segments []SegmentDecision) {
	for i := range segments {
		if segments[i].Allowed {
			continue
		}
		if segments[i].Unsupported != "" {
			segments[i].Reason = segments[i].Unsupported
			continue
		}
		segments[i].Reason = "no matching rule"
	}
}

func matchAnalyzedCommand(sess []Rule, always []Rule, op Op) (Match, bool) {
	analysis := AnalyzeCommandOp(op)
	if !analysis.Shell {
		return Match{}, false
	}
	if analysis.Unsupported != "" || len(analysis.Segments) == 0 {
		return Match{SegmentDecisions: []SegmentDecision{{Unsupported: analysis.Unsupported}}}, false
	}

	out := Match{RuleID: "shell-segments", Source: "segments"}
	allAllowed := true
	for _, segment := range analysis.Segments {
		decision := SegmentDecision{Argv: append([]string(nil), segment.Argv...), SourceText: segment.Source, Unsupported: segment.Unsupported}
		if segment.Unsupported != "" {
			allAllowed = false
			out.SegmentDecisions = append(out.SegmentDecisions, decision)
			continue
		}
		if r, ok := matchCmdArgvRules(sess, segment.Argv); ok {
			decision.Allowed = true
			decision.Source = "session"
			decision.RuleID = r.ID
			out.SegmentDecisions = append(out.SegmentDecisions, decision)
			continue
		}
		if r, ok := matchCmdArgvRules(always, segment.Argv); ok {
			decision.Allowed = true
			decision.Source = "always"
			decision.RuleID = r.ID
			out.SegmentDecisions = append(out.SegmentDecisions, decision)
			continue
		}
		allAllowed = false
		out.SegmentDecisions = append(out.SegmentDecisions, decision)
	}
	return out, allAllowed
}

func matchCmdArgvRules(rs []Rule, argv []string) (Rule, bool) {
	for _, r := range rs {
		if r.OpType != "cmd.run" || r.Cmd == nil {
			continue
		}
		if argvHasPrefix(argv, r.Cmd.ArgvPrefix) {
			return r, true
		}
	}
	return Rule{}, false
}

func matchExactCmdArgvRule(sess, always []Rule, argv []string) (Rule, string, bool) {
	for _, candidate := range []struct {
		source string
		rules  []Rule
	}{{source: "session", rules: sess}, {source: "always", rules: always}} {
		for _, rule := range candidate.rules {
			if rule.OpType != "cmd.run" || rule.Cmd == nil || rule.Cmd.TailAny || len(rule.Cmd.ArgvPrefix) != len(argv) {
				continue
			}
			exact := true
			for i := range argv {
				if strings.Contains(rule.Cmd.ArgvPrefix[i], "*") || rule.Cmd.ArgvPrefix[i] != argv[i] {
					exact = false
					break
				}
			}
			if exact {
				return rule, candidate.source, true
			}
		}
	}
	return Rule{}, "", false
}

func ruleMatches(r Rule, op Op) bool {
	if r.OpType != op.Type {
		return false
	}

	switch op.Type {
	case "cmd.run":
		if r.Cmd == nil {
			return false
		}
		var p struct {
			Argv []string `json:"argv"`
		}
		if err := json.Unmarshal(op.Payload, &p); err != nil {
			return false
		}
		return argvHasPrefix(p.Argv, r.Cmd.ArgvPrefix)
	case "fs.read", "fs.patch_unified", "fs.upload", "fs.download", "fs.append_block", "fs.replace_literal", "conf.set", "conf.set_kv":
		if r.Path == nil {
			return false
		}
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(op.Payload, &p); err != nil {
			return false
		}
		return pathMatches(p.Path, *r.Path)
	default:
		// MVP: only cmd.run + basic path operations.
		return false
	}
}

func argvHasPrefix(argv, prefix []string) bool {
	if len(prefix) == 0 {
		return false
	}
	if len(argv) < len(prefix) {
		return false
	}
	for i := range prefix {
		if strings.Contains(prefix[i], "*") {
			if !globMatch(prefix[i], argv[i]) {
				return false
			}
			continue
		}
		if argv[i] != prefix[i] {
			return false
		}
	}
	return true
}

func pathMatches(path string, r PathRule) bool {
	// Defensive canonicalization: admission already rejects non-canonical
	// paths, but rules are also matched from other paths (timed grants).
	// Match the kernel-resolved location, never a literal "../" tail that
	// escapes the rule scope. Rule patterns themselves are trusted
	// operator input (a trailing slash is meaningful) and stay verbatim.
	if cleaned := filepath.Clean(path); cleaned != path {
		path = cleaned
	}
	if r.Exact != "" {
		return path == r.Exact
	}
	if r.Prefix != "" {
		return strings.HasPrefix(path, r.Prefix)
	}
	if r.Glob != "" {
		return globMatch(r.Glob, path)
	}
	return false
}

// globMatch supports a minimal single-star glob: `prefix*suffix`.
func globMatch(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	if strings.Count(pattern, "*") > 1 {
		return multiStarGlobMatch(pattern, s)
	}
	idx := strings.Index(pattern, "*")
	if idx < 0 {
		return pattern == s
	}
	pre := pattern[:idx]
	suf := pattern[idx+1:]
	if !strings.HasPrefix(s, pre) {
		return false
	}
	if suf == "" {
		return true
	}
	return strings.HasSuffix(s, suf)
}

func multiStarGlobMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	pos := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		if i == 0 && !strings.HasPrefix(s, part) {
			return false
		}
		idx := strings.Index(s[pos:], part)
		if idx < 0 {
			return false
		}
		pos += idx + len(part)
	}
	last := parts[len(parts)-1]
	if last != "" && !strings.HasSuffix(s, last) {
		return false
	}
	return true
}
