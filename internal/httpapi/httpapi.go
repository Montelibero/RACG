package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/itolstov/racg/internal/application"
	"github.com/itolstov/racg/internal/auth"
	"github.com/itolstov/racg/internal/config"
	"github.com/itolstov/racg/internal/configedit"
	"github.com/itolstov/racg/internal/events"
	"github.com/itolstov/racg/internal/executor"
	"github.com/itolstov/racg/internal/outputfilter"
	"github.com/itolstov/racg/internal/rules"
	"github.com/itolstov/racg/internal/store"
	"github.com/itolstov/racg/internal/version"
	"mvdan.cc/sh/v3/syntax"
	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"
)

//go:embed openapi.json
var openapiFS embed.FS

type Option func(*API)

var _ application.InteractiveBackend = (*API)(nil)

func WithPairing(p *auth.Pairing) Option {
	return func(a *API) { a.pairing = p }
}

func WithTokenManager(m *auth.TokenManager) Option {
	return func(a *API) { a.tokens = m }
}

func WithHub(h *events.Hub) Option {
	return func(a *API) { a.hub = h }
}

func WithRulesEngine(e *rules.Engine) Option {
	return func(a *API) { a.rules = e }
}

func WithExecutor(x CmdRunner) Option {
	return func(a *API) { a.exec = x }
}

func WithStore(s *store.Store) Option {
	return func(a *API) { a.st = s }
}

// WithApproverPairingToken sets the raw one-time approver enrollment token.
func WithApproverPairingToken(token []byte) Option {
	return func(a *API) { a.approverPairingToken = token }
}

type CmdRunner interface {
	Run(ctx context.Context, s executor.Spec) executor.Result
}

type API struct {
	cfg config.Config

	pairing *auth.Pairing
	tokens  *auth.TokenManager
	hub     *events.Hub
	rules   *rules.Engine
	exec    CmdRunner
	st      *store.Store
	sem     chan struct{}

	mu             sync.Mutex
	lockedClientIP string
	endedSessions  map[string]bool
	knownSessions  map[string]bool

	// renewMu serializes session.renew creation so concurrent expired
	// clients get exactly one pending prompt per session.
	renewMu sync.Mutex

	reqsMu sync.Mutex
	reqs   map[string]requestRecord

	runningMu sync.Mutex
	running   map[string]context.CancelFunc

	liveMu sync.Mutex
	live   map[string]*liveOutput

	transferMu sync.Mutex
	// fallbackTransferDir caches the private temp dir used when DBPath is
	// in-memory or empty (see transferDir).
	fallbackTransferDir string

	approverMu                  sync.Mutex
	approverChallenges          map[string]time.Time
	approverPairingToken        []byte
	approverPairingTokenExpires time.Time
	serverName                  string

	// tls is the on-demand HTTPS port of an interactive server; nil on the
	// headless pipeline, where /v1/tls* answers TLS_UNAVAILABLE.
	tls TLSController
}

type requestRecord struct {
	ID     string          `json:"request_id"`
	Status string          `json:"status"`
	Op     json.RawMessage `json:"op"`

	Decision *decisionRecord `json:"decision,omitempty"`
	Result   *resultRecord   `json:"result,omitempty"`

	RiskFlags []string `json:"risk_flags,omitempty"`

	SessionID string `json:"session_id,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

// Compatibility aliases keep existing API callers and wire records unchanged.
type TUIRequest = application.RequestSummary
type TUIRequestInfo = application.RequestInfo
type TUIRuleSession = application.RuleSession
type ManualRuleInput = application.ManualRuleInput
type RuleScopeCandidate = application.RuleScopeCandidate
type decisionRecord = application.DecisionRecord
type resultRecord = application.ResultRecord

type liveOutput struct {
	combined  []byte
	truncated bool
	updatedAt time.Time
	maxBytes  int
	requestID string
}

func (o *liveOutput) append(stream string, b []byte) {
	if len(b) == 0 {
		return
	}
	prefix := []byte("O: ")
	if stream == "stderr" {
		prefix = []byte("E: ")
	}

	chunk := append(prefix, b...)

	o.combined = append(o.combined, chunk...)
	if len(o.combined) > o.maxBytes {
		// Keep tail.
		o.truncated = true
		o.combined = o.combined[len(o.combined)-o.maxBytes:]
	}
	o.updatedAt = time.Now().UTC()
}

func (a *API) GetLiveJobOutput(requestID string) (combined string, truncated bool) {
	a.liveMu.Lock()
	o := a.live[requestID]
	a.liveMu.Unlock()
	if o == nil {
		return "", false
	}
	return outputfilter.Redact(string(o.combined)), o.truncated
}

func (a *API) SubscribeEvents(buf int) (<-chan events.Event, func()) {
	return a.hub.Subscribe(buf)
}

func (a *API) RegeneratePairingCode() {
	a.pairing.Regenerate()
}

func (a *API) PairingExpiresIn() time.Duration {
	return a.pairing.ExpiresIn()
}

// RehydrateFromStore loads persisted requests into memory so they are visible to TUI and HTTP endpoints
// after a restart. MVP policy: do not resume executions; RUNNING requests are marked FAILED.
func (a *API) RehydrateFromStore(ctx context.Context) error {
	if a.st == nil {
		return nil
	}

	reqs, err := a.st.ListRequestsByStatus(ctx, []string{"PENDING_APPROVAL", "APPROVED", "QUEUED", "RUNNING"}, 5000)
	if err != nil {
		return err
	}

	now := time.Now().UTC()

	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()

	for _, r := range reqs {
		status := r.Status
		var res *resultRecord

		// Option 1: never resume. Mark RUNNING as FAILED and write an execution row if missing.
		if status == "RUNNING" {
			status = "FAILED"
			_ = a.st.UpdateRequestStatus(ctx, r.ID, "FAILED")
			if _, err := a.st.GetExecution(ctx, r.ID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					msg := "server restarted"
					_ = a.st.InsertExecution(ctx, store.Execution{
						RequestID:       r.ID,
						StartedAt:       now,
						FinishedAt:      now,
						DurationMs:      0,
						ExitCode:        -1,
						Status:          "FAILED",
						Stdout:          "",
						Stderr:          msg,
						StdoutTruncated: false,
						StderrTruncated: false,
						StdoutSHA256:    sha256Hex(nil),
						StderrSHA256:    sha256Hex([]byte(msg)),
					})
				}
			}
		}

		var op rules.Op
		_ = json.Unmarshal([]byte(r.OpJSON), &op)

		var riskFlags []string
		_ = json.Unmarshal([]byte(r.RiskFlagsJSON), &riskFlags)

		rec := requestRecord{
			ID:        r.ID,
			Status:    status,
			Op:        json.RawMessage(r.OpJSON),
			RiskFlags: riskFlags,
			SessionID: r.SessionID,
			ClientID:  r.ClientID,
			CreatedAt: r.CreatedAt.UTC().Format(time.RFC3339Nano),
		}

		if d, err := a.st.GetDecision(ctx, r.ID); err == nil {
			rec.Decision = &decisionRecord{
				Decision:       d.Decision,
				DecisionSource: d.DecisionSource,
				DecidedAt:      d.DecidedAt.UTC().Format(time.RFC3339Nano),
				RuleID:         d.RuleID,
			}
		}

		if e, err := a.st.GetExecution(ctx, r.ID); err == nil {
			res = &resultRecord{
				StartedAt:       e.StartedAt.UTC().Format(time.RFC3339Nano),
				FinishedAt:      e.FinishedAt.UTC().Format(time.RFC3339Nano),
				DurationMs:      e.DurationMs,
				ExitCode:        e.ExitCode,
				Status:          e.Status,
				Stdout:          e.Stdout,
				Stderr:          e.Stderr,
				StdoutTruncated: e.StdoutTruncated,
				StderrTruncated: e.StderrTruncated,
				StdoutSHA256:    e.StdoutSHA256,
				StderrSHA256:    e.StderrSHA256,
			}
			rec.Result = res
		}

		a.reqs[r.ID] = rec
	}

	return nil
}

func New(cfg config.Config, opts ...Option) *API {
	serverName := strings.TrimSpace(cfg.ServerID)
	if serverName == "" {
		serverName, _ = os.Hostname()
	}
	a := &API{
		cfg:                cfg,
		reqs:               map[string]requestRecord{},
		running:            map[string]context.CancelFunc{},
		live:               map[string]*liveOutput{},
		serverName:         serverName,
		approverChallenges: map[string]time.Time{},
		endedSessions:      map[string]bool{},
		knownSessions:      map[string]bool{},
	}

	a.pairing = auth.NewPairing(6, time.Duration(cfg.PairingCodeTTLSeconds)*time.Second, auth.RealClock{})
	a.tokens = auth.NewTokenManager(auth.RealClock{})
	a.hub = events.NewHub()
	a.rules = rules.NewEngine()
	a.exec = executor.New(executor.Options{
		MaxOutputBytes: cfg.MaxOutputBytes,
		KillGrace:      time.Duration(cfg.KillGraceSec) * time.Second,
	})
	a.sem = make(chan struct{}, cfg.MaxConcurrency)

	for _, o := range opts {
		o(a)
	}
	return a
}

func (a *API) PairingCode() string {
	return a.pairing.Code()
}

// ApproverPairingToken returns the current enrollment token encoded for the
// setup QR payload (standard base64 of 32 raw bytes; the Android parser
// requires exactly that shape). Tokens are single-use (8.2) and expire after
// approverPairingTokenTTL; this lazily mints a fresh one for the manual
// serve-time test flow (--approver-setup-out).
func (a *API) ApproverPairingToken() string {
	token := a.approverTokenBytes()
	if len(token) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(token)
}

// MintApproverPairingToken invalidates any current enrollment token and
// issues a fresh single-use one. Used by the admin enrollment endpoint
// (racg approver-setup): every run produces a unique, one-shot QR.
func (a *API) MintApproverPairingToken() (string, time.Time, error) {
	token, err := randomTokenBytes()
	if err != nil {
		return "", time.Time{}, err
	}
	expires := time.Now().UTC().Add(approverPairingTokenTTL)
	a.approverMu.Lock()
	a.approverPairingToken = token
	a.approverPairingTokenExpires = expires
	a.approverMu.Unlock()
	return base64.StdEncoding.EncodeToString(token), expires, nil
}

// approverTokenBytes lazily generates the enrollment token. An empty token
// disables approver pairing.
func (a *API) approverTokenBytes() []byte {
	a.approverMu.Lock()
	defer a.approverMu.Unlock()
	if a.approverPairingTokenExpires.IsZero() || time.Now().After(a.approverPairingTokenExpires) {
		token, _ := randomTokenBytes()
		a.approverPairingToken = token
		a.approverPairingTokenExpires = time.Now().Add(approverPairingTokenTTL)
	}
	return a.approverPairingToken
}

// validApproverToken checks a client-supplied token hash (constant time)
// against the live, unexpired enrollment token. Returns the expected hex
// hash for message binding.
func (a *API) validApproverToken(tokenSHA256 string) (string, bool) {
	a.approverMu.Lock()
	defer a.approverMu.Unlock()
	if a.approverPairingToken == nil {
		return "", false
	}
	if !a.approverPairingTokenExpires.IsZero() && time.Now().After(a.approverPairingTokenExpires) {
		return "", false
	}
	tokenHash := sha256.Sum256(a.approverPairingToken)
	expectedTokenHex := hex.EncodeToString(tokenHash[:])
	if subtle.ConstantTimeCompare([]byte(expectedTokenHex), []byte(tokenSHA256)) != 1 {
		return "", false
	}
	return expectedTokenHex, true
}

func randomTokenBytes() ([]byte, error) {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	return token, nil
}

// ListPendingForTUI returns pending requests for display/approval.
func (a *API) ListPendingForTUI() []TUIRequest {
	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()
	return listForTUI(a.reqs, func(st string) bool { return st == "PENDING_APPROVAL" })
}

// DecideForTUI applies a decision without HTTP auth (used by in-process TUI).
func (a *API) DecideForTUI(requestID string, decision string) error {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok {
		return errors.New("REQUEST_NOT_FOUND")
	}
	claims := auth.Claims{SessionID: rec.SessionID, ClientID: rec.ClientID}
	return a.decideInternal(context.Background(), requestID, decision, claims)
}

type ApproverRequest struct {
	ID        string          `json:"id"`
	Status    string          `json:"status"`
	ClientID  string          `json:"client_id,omitempty"`
	Op        json.RawMessage `json:"op"`
	OpSHA256  string          `json:"op_sha256"`
	CreatedAt string          `json:"created_at,omitempty"`
}

func approverRequestFromRecord(rec requestRecord) ApproverRequest {
	copy := rec
	copy.SessionID = ""
	sum := sha256.Sum256(rec.Op)
	return ApproverRequest{ID: copy.ID, Status: copy.Status, ClientID: copy.ClientID, Op: copy.Op, OpSHA256: hex.EncodeToString(sum[:]), CreatedAt: copy.CreatedAt}
}

func (a *API) PendingForApprover() []ApproverRequest {
	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()
	out := make([]ApproverRequest, 0)
	for _, rec := range a.reqs {
		if rec.Status != "PENDING_APPROVAL" {
			continue
		}
		out = append(out, approverRequestFromRecord(rec))
	}
	return out
}

func (a *API) RequestForApprover(requestID string) (ApproverRequest, bool) {
	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()
	rec, ok := a.reqs[requestID]
	if !ok || rec.Status != "PENDING_APPROVAL" {
		return ApproverRequest{}, false
	}
	return approverRequestFromRecord(rec), true
}

func (a *API) DecideForApprover(requestID, decision, deviceID string) error {
	claims := auth.Claims{SessionID: "approver", ClientID: deviceID}
	return a.decideInternalWithSource(context.Background(), requestID, decision, claims, nil, "approver:"+deviceID)
}

func (a *API) DecideWithRuleForTUI(requestID string, decision string, rule rules.Rule) error {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok {
		return errors.New("REQUEST_NOT_FOUND")
	}
	claims := auth.Claims{SessionID: rec.SessionID, ClientID: rec.ClientID}
	return a.decideInternalWithRule(context.Background(), requestID, decision, claims, &rule)
}

func (a *API) DecideWithRulePatternForTUI(requestID string, decision string, pattern string) error {
	return a.DecideWithRulePatternsForTUI(requestID, decision, []string{pattern})
}

func (a *API) DecideWithRulePatternsForTUI(requestID string, decision string, patterns []string) error {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok {
		return errors.New("REQUEST_NOT_FOUND")
	}
	var op rules.Op
	if err := json.Unmarshal(rec.Op, &op); err != nil {
		return err
	}

	rulesToCreate := make([]rules.Rule, 0, len(patterns))
	for _, pattern := range patterns {
		if strings.TrimSpace(pattern) == "" {
			continue
		}
		rule, err := ruleFromScopePatternForOp(op, pattern)
		if err != nil {
			return err
		}
		rulesToCreate = append(rulesToCreate, rule)
	}
	if len(rulesToCreate) == 0 {
		return errors.New("empty rule pattern")
	}
	return a.DecideWithRulesForTUI(requestID, decision, rulesToCreate)
}

func (a *API) DecideWithRulesForTUI(requestID string, decision string, rulesToCreate []rules.Rule) error {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok {
		return errors.New("REQUEST_NOT_FOUND")
	}
	claims := auth.Claims{SessionID: rec.SessionID, ClientID: rec.ClientID}
	return a.decideInternalWithRules(context.Background(), requestID, decision, claims, rulesToCreate)
}

func (a *API) RuleScopeCandidatesForTUI(requestID string) []RuleScopeCandidate {
	candidates, _ := a.RuleScopeAnalysisForTUI(requestID)
	return candidates
}

func (a *API) RuleScopeAnalysisForTUI(requestID string) ([]RuleScopeCandidate, string) {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok {
		return nil, "request not found"
	}
	var op rules.Op
	if err := json.Unmarshal(rec.Op, &op); err != nil {
		return nil, "invalid request operation"
	}
	if manualPathRuleOp(op.Type) {
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(op.Payload, &p); err != nil || strings.TrimSpace(p.Path) == "" {
			return nil, "operation has no reusable file path"
		}
		pattern := p.Path
		if strings.Contains(pattern, "*") {
			pattern = "=" + pattern
		}
		return []RuleScopeCandidate{{OpType: op.Type, Segment: p.Path, Pattern: pattern}}, ""
	}
	analysis := rules.AnalyzeCommandOp(op)
	out := make([]RuleScopeCandidate, 0, len(analysis.Segments))
	problems := make([]string, 0)
	if analysis.Unsupported != "" {
		problems = append(problems, analysis.Unsupported)
	}
	for _, segment := range analysis.Segments {
		if segment.Unsupported != "" || len(segment.Argv) == 0 {
			detail := strings.TrimSpace(segment.Unsupported)
			if detail == "" {
				detail = "empty command segment"
			}
			if source := strings.TrimSpace(segment.Source); source != "" {
				detail = source + ": " + detail
			}
			problems = append(problems, detail)
			continue
		}
		exact := shellQuoteArgv(segment.Argv)
		out = append(out, RuleScopeCandidate{OpType: "cmd.run", Segment: exact, Pattern: exact})
	}
	if len(out) == 0 && len(problems) == 0 {
		problems = append(problems, "no reusable rule scope could be derived")
	}
	return dedupeScopeCandidates(out), strings.Join(problems, "\n")
}

func ruleFromScopePatternForOp(op rules.Op, pattern string) (rules.Rule, error) {
	if manualPathRuleOp(op.Type) {
		path := strings.TrimSpace(pattern)
		if path == "" {
			return rules.Rule{}, errors.New("empty path pattern")
		}
		if strings.HasPrefix(path, "=") {
			path = strings.TrimPrefix(path, "=")
			if path == "" {
				return rules.Rule{}, errors.New("empty exact path")
			}
			return rules.Rule{OpType: op.Type, Path: &rules.PathRule{Exact: path}}, nil
		}
		pathRule := &rules.PathRule{Exact: path}
		if strings.Contains(path, "*") {
			pathRule = &rules.PathRule{Glob: path}
		}
		return rules.Rule{OpType: op.Type, Path: pathRule}, nil
	}
	rule, err := ruleFromScopePattern(pattern)
	if err != nil {
		return rules.Rule{}, err
	}
	return rule, nil
}

func ruleFromScopePattern(pattern string) (rules.Rule, error) {
	if strings.ContainsAny(pattern, "'\"") {
		return ruleFromQuotedScopePattern(pattern)
	}
	argv := strings.Fields(strings.TrimSpace(pattern))
	if len(argv) == 0 {
		return rules.Rule{}, errors.New("empty rule pattern")
	}
	for _, arg := range argv {
		switch arg {
		case "&&", "||", "|", ";", "&":
			return rules.Rule{}, errors.New("shell separators are not allowed in rule pattern")
		}
		if strings.Contains(arg, "\n") {
			return rules.Rule{}, errors.New("shell separators are not allowed in rule pattern")
		}
	}
	return rules.Rule{OpType: "cmd.run", Cmd: &rules.CmdRule{ArgvPrefix: argv, TailAny: true}}, nil
}

func ruleFromQuotedScopePattern(pattern string) (rules.Rule, error) {
	parser := syntax.NewParser()
	file, err := parser.Parse(strings.NewReader(pattern), "")
	if err != nil {
		return rules.Rule{}, err
	}
	if len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) > 0 {
		return rules.Rule{}, errors.New("shell separators are not allowed in rule pattern")
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok {
		return rules.Rule{}, errors.New("shell separators are not allowed in rule pattern")
	}
	argv := make([]string, 0, len(call.Args))
	for _, word := range call.Args {
		arg, ok := staticScopeWord(word)
		if !ok {
			return rules.Rule{}, errors.New("dynamic shell words are not allowed in rule pattern")
		}
		argv = append(argv, arg)
	}
	if len(argv) == 0 {
		return rules.Rule{}, errors.New("empty rule pattern")
	}
	return rules.Rule{OpType: "cmd.run", Cmd: &rules.CmdRule{ArgvPrefix: argv, TailAny: true}}, nil
}

func staticScopeWord(w *syntax.Word) (string, bool) {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, qp := range p.Parts {
				lit, ok := qp.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

func shellQuoteArgv(argv []string) string {
	parts := make([]string, 0, len(argv))
	for _, arg := range argv {
		parts = append(parts, shellQuoteArg(arg))
	}
	return strings.Join(parts, " ")
}

func shellQuoteArg(arg string) string {
	if arg == "" {
		return "''"
	}
	if !strings.ContainsAny(arg, " \t\r\n|&;<>") {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
}

func dedupeScopeCandidates(in []RuleScopeCandidate) []RuleScopeCandidate {
	seen := map[string]bool{}
	out := make([]RuleScopeCandidate, 0, len(in))
	for _, c := range in {
		key := strings.TrimSpace(c.Pattern)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

func (a *API) KillForTUI(requestID string) error {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok {
		return errors.New("REQUEST_NOT_FOUND")
	}
	claims := auth.Claims{SessionID: rec.SessionID, ClientID: rec.ClientID}
	return a.killInternal(context.Background(), requestID, claims)
}

func (a *API) killInternal(ctx context.Context, requestID string, c auth.Claims) error {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok {
		return errors.New("REQUEST_NOT_FOUND")
	}

	// If not running yet, mark terminal and do not execute.
	if rec.Status == "PENDING_APPROVAL" || rec.Status == "APPROVED" || rec.Status == "QUEUED" {
		status := "KILLED"
		message := "killed before start"
		if rec.Status == "PENDING_APPROVAL" {
			status = "CANCELED"
			message = "canceled before approval"
		}
		now := time.Now().UTC()
		a.reqsMu.Lock()
		rec2 := a.reqs[requestID]
		rec2.Status = status
		if status == "KILLED" {
			rec2.Result = &resultRecord{
				StartedAt:  now.Format(time.RFC3339Nano),
				FinishedAt: now.Format(time.RFC3339Nano),
				DurationMs: 0,
				ExitCode:   -1,
				Status:     status,
				Stderr:     message,
			}
		}
		a.reqs[requestID] = rec2
		a.reqsMu.Unlock()
		var transferOp rules.Op
		_ = json.Unmarshal(rec.Op, &transferOp)
		a.cleanupUploadForOp(transferOp)

		if a.st != nil {
			_ = a.st.UpdateRequestStatus(ctx, requestID, status)
			if status == "KILLED" {
				_ = a.st.InsertExecution(ctx, store.Execution{
					RequestID:       requestID,
					StartedAt:       now,
					FinishedAt:      now,
					DurationMs:      0,
					ExitCode:        -1,
					Status:          status,
					Stdout:          "",
					Stderr:          message,
					StdoutTruncated: false,
					StderrTruncated: false,
					StdoutSHA256:    sha256Hex(nil),
					StderrSHA256:    sha256Hex([]byte(message)),
				})
			}
		}

		a.hub.Publish(events.Event{
			Type:      "request.finished",
			RequestID: requestID,
			SessionID: c.SessionID,
			ClientID:  c.ClientID,
			Data: map[string]any{
				"status": status,
			},
		})
		return nil
	}

	a.runningMu.Lock()
	cancel, okCancel := a.running[requestID]
	a.runningMu.Unlock()
	if okCancel {
		cancel()
	}
	return nil
}

func (a *API) ListRunningForTUI() []TUIRequest {
	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()
	return listForTUI(a.reqs, func(st string) bool { return st == "RUNNING" })
}

// ListJobsForTUI returns running jobs, and optionally finished ones, for jobs panel.
func (a *API) ListJobsForTUI(includeFinished bool) []TUIRequest {
	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()
	out := listForTUI(a.reqs, func(st string) bool {
		if st == "RUNNING" || st == "APPROVED" || st == "QUEUED" {
			return true
		}
		if !includeFinished {
			return false
		}
		switch st {
		case "SUCCEEDED", "FAILED", "TIMED_OUT", "KILLED", "CANCELED", "DENIED":
			return true
		default:
			return false
		}
	})
	out = withoutSessionRenewals(out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func (a *API) ListApprovedForTUI() []TUIRequest {
	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()
	out := listForTUI(a.reqs, func(st string) bool { return st == "APPROVED" || st == "QUEUED" })
	return withoutSessionRenewals(out)
}

// withoutSessionRenewals keeps the Jobs panel about operations. Renewal
// prompts live in the Pending list until decided and in History afterwards.
func withoutSessionRenewals(items []TUIRequest) []TUIRequest {
	out := items[:0]
	for _, it := range items {
		if it.IsSessionRenew {
			continue
		}
		out = append(out, it)
	}
	return out
}

func (a *API) ListSessionRulesForTUI() []store.RuleRow {
	if a.rules == nil {
		return nil
	}
	snap := a.rules.SessionRulesSnapshot()
	out := make([]store.RuleRow, 0)
	for sessionID, rs := range snap {
		for _, r := range rs {
			row := store.RuleRow{
				RuleID:  r.ID,
				Source:  "session",
				OpType:  r.OpType,
				Enabled: true,
			}
			if r.Cmd != nil && len(r.Cmd.ArgvPrefix) > 0 {
				b, err := json.Marshal(r.Cmd.ArgvPrefix)
				if err == nil {
					s := string(b)
					row.CmdArgvJSON = &s
				}
			}
			if r.Path != nil {
				if r.Path.Exact != "" {
					v := r.Path.Exact
					row.PathExact = &v
				}
				if r.Path.Prefix != "" {
					v := r.Path.Prefix
					row.PathPrefix = &v
				}
				if r.Path.Glob != "" {
					v := r.Path.Glob
					row.PathGlob = &v
				}
			}
			if sessionID != "" {
				row.Source = "session:" + sessionID
			}
			out = append(out, row)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func (a *API) AddManualRuleForTUI(input ManualRuleInput) (string, error) {
	rule, err := manualRuleFromInput(input)
	if err != nil {
		return "", err
	}
	rule.ID = uuid.NewString()

	switch strings.ToLower(strings.TrimSpace(input.Source)) {
	case "session":
		sessionID := strings.TrimSpace(input.SessionID)
		if sessionID == "" {
			return "", errors.New("session is required")
		}
		if a.st == nil {
			return "", errors.New("store is not configured")
		}
		sess, err := a.st.GetSession(context.Background(), sessionID)
		if err != nil {
			return "", fmt.Errorf("session not found: %w", err)
		}
		if sess.EndedAt != nil {
			return "", errors.New("session has ended")
		}
		if a.rules == nil {
			return "", errors.New("rule engine is not configured")
		}
		a.rules.AddSession(sessionID, rule)
	case "always":
		if a.st == nil {
			return "", errors.New("store is not configured")
		}
		if a.rules == nil {
			return "", errors.New("rule engine is not configured")
		}
		if manualRuleMayMatchDangerousOperation(rule) && !a.cfg.AllowAlwaysForDangerous {
			return "", errors.New("ALLOW_ALWAYS_NOT_PERMITTED")
		}
		if err := a.st.InsertAlwaysRule(context.Background(), rule, time.Now().UTC()); err != nil {
			return "", err
		}
		a.rules.AddAlways(rule)
	default:
		return "", errors.New("source must be session or always")
	}
	return rule.ID, nil
}

func (a *API) ListManualRuleSessionsForTUI() ([]TUIRuleSession, error) {
	if a.st == nil {
		return nil, errors.New("store is not configured")
	}
	sessions, err := a.st.ListOpenSessions(context.Background())
	if err != nil {
		return nil, err
	}
	a.reqsMu.Lock()
	clients := make(map[string]string)
	for _, rec := range a.reqs {
		if rec.SessionID != "" && rec.ClientID != "" {
			clients[rec.SessionID] = rec.ClientID
		}
	}
	a.reqsMu.Unlock()
	out := make([]TUIRuleSession, 0, len(sessions))
	for _, sess := range sessions {
		out = append(out, TUIRuleSession{ID: sess.ID, ClientID: clients[sess.ID], StartedAt: sess.StartedAt})
	}
	return out, nil
}

func (a *API) SetAlwaysRuleEnabledForTUI(ruleID string, enabled bool) error {
	if a.st == nil || a.rules == nil {
		return errors.New("rule storage is not configured")
	}
	var err error
	if enabled {
		err = a.st.EnableRule(context.Background(), ruleID)
	} else {
		err = a.st.DisableRule(context.Background(), ruleID, time.Now().UTC())
	}
	if err != nil {
		return err
	}
	return a.reloadAlwaysRulesForTUI()
}

func (a *API) DeleteRuleForTUI(source, ruleID string) error {
	if a.rules == nil {
		return errors.New("rule engine is not configured")
	}
	if strings.HasPrefix(source, "session:") {
		sessionID := strings.TrimPrefix(source, "session:")
		if sessionID == "" || !a.rules.RemoveSessionRule(sessionID, ruleID) {
			return errors.New("session rule not found")
		}
		return nil
	}
	if source != "always" {
		return errors.New("unsupported rule source")
	}
	if a.st == nil {
		return errors.New("rule storage is not configured")
	}
	if err := a.st.DeleteRule(context.Background(), ruleID); err != nil {
		return err
	}
	return a.reloadAlwaysRulesForTUI()
}

func (a *API) reloadAlwaysRulesForTUI() error {
	always, err := a.st.LoadEnabledAlwaysRules(context.Background())
	if err != nil {
		return err
	}
	a.rules.ReplaceAlways(always)
	return nil
}

func manualRuleFromInput(input ManualRuleInput) (rules.Rule, error) {
	opType := strings.TrimSpace(input.OpType)
	match := strings.ToLower(strings.TrimSpace(input.Match))
	pattern := strings.TrimSpace(input.Pattern)
	if pattern == "" {
		return rules.Rule{}, errors.New("scope is required")
	}
	if opType == "cmd.run" {
		if match != "command" {
			return rules.Rule{}, errors.New("cmd.run requires command match")
		}
		return ruleFromScopePattern(pattern)
	}
	if !manualPathRuleOp(opType) {
		return rules.Rule{}, errors.New("unsupported rule operation")
	}
	pathRule := &rules.PathRule{}
	switch match {
	case "exact":
		pathRule.Exact = pattern
	case "prefix":
		pathRule.Prefix = pattern
	case "glob":
		pathRule.Glob = pattern
	default:
		return rules.Rule{}, errors.New("path operation requires exact, prefix, or glob match")
	}
	return rules.Rule{OpType: opType, Path: pathRule}, nil
}

func manualRuleMayMatchDangerousOperation(rule rules.Rule) bool {
	return application.RuleMayMatchDangerousOperation(rule)
}

func manualPathRuleOp(opType string) bool {
	switch opType {
	case "fs.read", "fs.patch_unified", "fs.upload", "fs.download", "fs.append_block", "fs.replace_literal", "conf.set", "conf.set_kv":
		return true
	default:
		return false
	}
}

func (a *API) GetRequestInfoForTUI(requestID string) (TUIRequestInfo, bool) {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok {
		return TUIRequestInfo{}, false
	}
	return TUIRequestInfo{
		ID:        rec.ID,
		Status:    rec.Status,
		Summary:   summarizeOp(rec),
		Details:   a.tuiDetails(rec),
		SessionID: rec.SessionID,
		ClientID:  rec.ClientID,
		RiskFlags: append([]string(nil), rec.RiskFlags...),
		CreatedAt: rec.CreatedAt,
		// Session renewal prompts are not operations; the TUI renders
		// Extend/Deny instead of reusable-rule scopes.
		IsSessionRenew: requestOpType(rec) == "session.renew",
		Decision:       rec.Decision,
		Result:         rec.Result,
	}, true
}

func listForTUI(m map[string]requestRecord, want func(string) bool) []TUIRequest {
	out := make([]TUIRequest, 0, 64)
	for _, rec := range m {
		if !want(rec.Status) {
			continue
		}
		out = append(out, TUIRequest{
			ID:             rec.ID,
			Status:         rec.Status,
			Summary:        summarizeOp(rec),
			Details:        tuiDetails(rec),
			SessionID:      rec.SessionID,
			ClientID:       rec.ClientID,
			RiskFlags:      append([]string(nil), rec.RiskFlags...),
			CreatedAt:      rec.CreatedAt,
			IsSessionRenew: requestOpType(rec) == "session.renew",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	mux.HandleFunc("/openapi.json", a.handleOpenAPI)
	mux.HandleFunc("/v1/info", a.handleInfo)
	mux.HandleFunc("/v1/session/open", a.handleSessionOpen)
	mux.HandleFunc("/v1/session/renew", a.handleSessionRenew)
	mux.HandleFunc("/v1/session/renewal/", a.handleSessionRenewalStatus)
	mux.HandleFunc("/v1/session/me", a.withAuth(a.handleSessionMe))
	mux.HandleFunc("/v1/uploads", a.withAuth(a.handleUploadStage))
	mux.HandleFunc("/v1/requests", a.withAuth(a.handleRequests))
	mux.HandleFunc("/v1/requests/", a.withAuth(a.handleRequestByID))
	mux.HandleFunc("/v1/events", a.handleEventsWS)
	a.registerTLSRoutes(mux)
	a.registerApproverRoutes(mux)

	if !a.cfg.LockFirstClientAddr {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := remoteIP(r)
		a.mu.Lock()
		locked := a.lockedClientIP
		a.mu.Unlock()
		if locked != "" && locked != ip {
			writeError(w, http.StatusForbidden, "CLIENT_ADDR_LOCKED", "client address is locked", "")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *API) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	b, err := openapiFS.ReadFile("openapi.json")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error(), "")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (a *API) handleInfo(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"server_version": version.Version,
		"server_id":      a.serverName,
		"api_versions":   []string{"v1"},
		"ws_url":         "/v1/events",
		"openapi_url":    "/openapi.json",
		"privilege_mode": "root",
		"limits": map[string]any{
			"default_timeout_sec": a.cfg.DefaultTimeoutSec,
			"max_output_bytes":    a.cfg.MaxOutputBytes,
			"max_concurrency":     a.cfg.MaxConcurrency,
			"max_transfer_bytes":  0,
		},
		"features": map[string]any{
			"lock_first_client_addr": a.cfg.LockFirstClientAddr,
		},
		"tls": a.tlsInfo(),
		"supported_ops": []string{
			"cmd.run",
			"fs.read",
			"fs.patch_unified",
			"fs.upload",
			"fs.download",
			"conf.set",
			"svc.status",
			"svc.restart",
			"svc.logs",
		},
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) handleSessionOpen(w http.ResponseWriter, r *http.Request) {
	if a.cfg.LockFirstClientAddr {
		ip := remoteIP(r)
		a.mu.Lock()
		if a.lockedClientIP == "" {
			// Lock on first successful pairing.
		} else if a.lockedClientIP != ip {
			a.mu.Unlock()
			writeError(w, http.StatusForbidden, "CLIENT_ADDR_LOCKED", "client address is locked", "")
			return
		}
		a.mu.Unlock()
	}

	var req struct {
		ClientID    string `json:"client_id"`
		PairingCode string `json:"pairing_code"`
	}
	if err := decodeJSON(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error(), "")
		return
	}
	if strings.TrimSpace(req.ClientID) == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "client_id is required", "")
		return
	}

	if err := a.pairing.Consume(req.PairingCode); err != nil {
		code, status := mapPairingErr(err)
		writeError(w, status, code, code, "")
		return
	}

	if a.cfg.LockFirstClientAddr {
		ip := remoteIP(r)
		a.mu.Lock()
		if a.lockedClientIP == "" {
			a.lockedClientIP = ip
		}
		a.mu.Unlock()
	}

	startedAt := time.Now().UTC()
	sessionID := uuid.NewString()
	if a.st != nil {
		if err := a.st.InsertSession(r.Context(), store.Session{ID: sessionID, StartedAt: startedAt}); err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error(), "")
			return
		}
	}
	tok, exp := a.tokens.Issue(sessionID, req.ClientID, time.Duration(a.cfg.SessionTTLHours)*time.Hour)

	resp := map[string]any{
		"session_id":     sessionID,
		"session_token":  tok,
		"expires_at":     exp.Format(time.RFC3339Nano),
		"server_version": version.Version,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) handleSessionMe(w http.ResponseWriter, r *http.Request, c auth.Claims) {
	role := c.Role
	if role == "" {
		role = auth.RoleOperator
	}
	resp := map[string]any{
		"session_id":     c.SessionID,
		"client_id":      c.ClientID,
		"role":           role,
		"expires_at":     c.ExpiresAt.Format(time.RFC3339Nano),
		"privilege_mode": "root",
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) handleRequests(w http.ResponseWriter, r *http.Request, c auth.Claims) {
	switch r.Method {
	case http.MethodPost:
		// continue
	case http.MethodGet:
		a.handleRequestsList(w, r, c)
		return
	default:
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
		return
	}

	var req struct {
		Op          rules.Op `json:"op"`
		ClientReqID string   `json:"client_req_id"`
	}
	if err := decodeJSON(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error(), "")
		return
	}

	if strings.TrimSpace(req.Op.Type) == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "op.type is required", "")
		return
	}
	// Renewals are minted by the server for an expired session. A live agent
	// must not be able to create one (and extend its own lifetime) through
	// the normal request endpoint.
	if req.Op.Type == "session.renew" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "session.renew is server-issued", "")
		return
	}
	if len(req.Op.Payload) == 0 {
		req.Op.Payload = []byte(`{}`)
	}
	if err := a.prepareTransferOp(c, &req.Op); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error(), "")
		return
	}

	id := uuid.NewString()
	createdAt := time.Now().UTC()
	rec := requestRecord{
		ID:        id,
		Status:    "PENDING_APPROVAL",
		Op:        mustJSON(req.Op),
		RiskFlags: riskFlags(req.Op),
		SessionID: c.SessionID,
		ClientID:  c.ClientID,
		CreatedAt: createdAt.Format(time.RFC3339Nano),
	}
	respStatus := rec.Status

	if a.st != nil {
		rf, _ := json.Marshal(rec.RiskFlags)
		if err := a.st.InsertRequest(r.Context(), store.Request{
			ID:            id,
			SessionID:     c.SessionID,
			ClientID:      c.ClientID,
			Status:        rec.Status,
			OpJSON:        string(rec.Op),
			RiskFlagsJSON: string(rf),
			CreatedAt:     createdAt,
		}); err != nil {
			a.reqsMu.Lock()
			delete(a.reqs, id)
			a.reqsMu.Unlock()
			a.cleanupUploadForOp(req.Op)
			writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error(), "")
			return
		}
	}

	a.reqsMu.Lock()
	a.reqs[id] = rec
	a.reqsMu.Unlock()

	a.hub.Publish(events.Event{
		Type:      "request.created",
		RequestID: id,
		SessionID: c.SessionID,
		ClientID:  c.ClientID,
		Data: map[string]any{
			"status": rec.Status,
		},
	})

	// Automatic and local TUI decisions share the same pending-state lock.
	respStatus, err := a.approveByRule(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DECISION_PERSISTENCE_FAILED", "request remains pending; resolve server storage error and review this request in the TUI: "+err.Error(), id)
		return
	}

	resp := map[string]any{"request_id": id, "status": respStatus}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) handleRequestsList(w http.ResponseWriter, r *http.Request, c auth.Claims) {
	query := r.URL.Query()
	status := strings.TrimSpace(query.Get("status"))
	scope := query.Get("scope")
	if !c.IsOperator() {
		// Agent tokens never list beyond their own session, whatever
		// the query string says.
		scope = "session"
	}
	if scope == "session" {
		// Recent history of the calling token's own session. The filter
		// comes from the server-side session claim, never from the wire,
		// so one agent cannot enumerate another session's requests.
		limit := 10
		if v := strings.TrimSpace(query.Get("limit")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 100 {
				limit = n
			}
		}
		a.reqsMu.Lock()
		out := make([]requestRecord, 0, limit)
		for _, rec := range a.reqs {
			if rec.SessionID != c.SessionID {
				continue
			}
			if status != "" && rec.Status != status {
				continue
			}
			out = append(out, rec)
		}
		a.reqsMu.Unlock()
		sort.Slice(out, func(i, j int) bool {
			return requestCreatedAt(out[i]).After(requestCreatedAt(out[j]))
		})
		if len(out) > limit {
			out = out[:limit]
		}
		for i := range out {
			if !requestUnredacted(r) {
				out[i] = redactRequestRecord(out[i])
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"requests": out})
		return
	}
	if status == "" {
		status = "PENDING_APPROVAL"
	}
	limit := 100

	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()
	var out []requestRecord
	for _, rec := range a.reqs {
		if rec.Status == status {
			if !requestUnredacted(r) {
				rec = redactRequestRecord(rec)
			}
			out = append(out, rec)
			if len(out) >= limit {
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": out})
}

func requestCreatedAt(rec requestRecord) time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, rec.CreatedAt)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func (a *API) executeApprovedRequest(requestID string, c auth.Claims, op rules.Op) {
	// Renewals only extend authorization; they are never executed.
	if op.Type == "session.renew" {
		return
	}
	a.reqsMu.Lock()
	rec0, ok0 := a.reqs[requestID]
	a.reqsMu.Unlock()
	if ok0 && rec0.Status == "KILLED" {
		return
	}

	// The request is approved but has not acquired an execution slot yet.
	a.reqsMu.Lock()
	rec0, ok0 = a.reqs[requestID]
	if ok0 && rec0.Status == "APPROVED" {
		rec0.Status = "QUEUED"
		a.reqs[requestID] = rec0
	}
	a.reqsMu.Unlock()
	if ok0 && rec0.Status == "QUEUED" {
		if a.st != nil {
			_ = a.st.UpdateRequestStatus(context.Background(), requestID, "QUEUED")
		}
		a.hub.Publish(events.Event{
			Type:      "request.queued",
			RequestID: requestID,
			SessionID: c.SessionID,
			ClientID:  c.ClientID,
			Data: map[string]any{
				"status": "QUEUED",
			},
		})
	}

	// Bounded concurrency.
	a.sem <- struct{}{}
	defer func() { <-a.sem }()

	a.reqsMu.Lock()
	rec0, ok0 = a.reqs[requestID]
	a.reqsMu.Unlock()
	if ok0 && rec0.Status == "KILLED" {
		return
	}

	// Mark RUNNING.
	startedAt := time.Now().UTC()
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	if ok {
		rec.Status = "RUNNING"
		a.reqs[requestID] = rec
	}
	a.reqsMu.Unlock()

	if a.st != nil {
		_ = a.st.UpdateRequestStatus(context.Background(), requestID, "RUNNING")
	}

	a.hub.Publish(events.Event{
		Type:      "request.started",
		RequestID: requestID,
		SessionID: c.SessionID,
		ClientID:  c.ClientID,
		Data: map[string]any{
			"status": "RUNNING",
		},
	})

	var rr *resultRecord
	var finishedAt time.Time
	switch op.Type {
	case "cmd.run":
		var payload struct {
			Argv          []string `json:"argv"`
			Cwd           string   `json:"cwd"`
			TimeoutSec    int      `json:"timeout_sec"`
			StdinUploadID string   `json:"stdin_upload_id"`
		}
		_ = json.Unmarshal(op.Payload, &payload)
		stdin, stdinErr := a.openStagedCommandInput(c, op)
		if stdinErr != nil {
			finishedAt = time.Now().UTC()
			message := stdinErr.Error()
			rr = &resultRecord{
				StartedAt: startedAt.Format(time.RFC3339Nano), FinishedAt: finishedAt.Format(time.RFC3339Nano),
				DurationMs: finishedAt.Sub(startedAt).Milliseconds(), ExitCode: -1, Status: "FAILED", Stderr: message,
				StdoutSHA256: sha256Hex(nil), StderrSHA256: sha256Hex([]byte(message)),
			}
			break
		}
		timeout := time.Duration(payload.TimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = time.Duration(a.cfg.DefaultTimeoutSec) * time.Second
		}

		execCtx, cancel := context.WithCancel(context.Background())
		a.runningMu.Lock()
		a.running[requestID] = cancel
		a.runningMu.Unlock()

		a.liveMu.Lock()
		a.live[requestID] = &liveOutput{maxBytes: a.cfg.MaxOutputBytes * 2, requestID: requestID}
		a.liveMu.Unlock()

		res := a.exec.Run(execCtx, executor.Spec{
			Argv:    payload.Argv,
			Cwd:     payload.Cwd,
			Stdin:   stdin,
			Timeout: timeout,
			OnStdout: func(b []byte) {
				a.liveMu.Lock()
				if o := a.live[requestID]; o != nil {
					o.append("stdout", b)
				}
				a.liveMu.Unlock()
				a.hub.Publish(events.Event{
					Type:      "request.output",
					RequestID: requestID,
					SessionID: c.SessionID,
					ClientID:  c.ClientID,
					Data: map[string]any{
						"stream": "stdout",
						"chunk":  string(b),
					},
				})
			},
			OnStderr: func(b []byte) {
				a.liveMu.Lock()
				if o := a.live[requestID]; o != nil {
					o.append("stderr", b)
				}
				a.liveMu.Unlock()
				a.hub.Publish(events.Event{
					Type:      "request.output",
					RequestID: requestID,
					SessionID: c.SessionID,
					ClientID:  c.ClientID,
					Data: map[string]any{
						"stream": "stderr",
						"chunk":  string(b),
					},
				})
			},
		})
		if stdin != nil {
			_ = stdin.Close()
		}
		a.runningMu.Lock()
		delete(a.running, requestID)
		a.runningMu.Unlock()

		finishedAt = time.Now().UTC()
		rr = &resultRecord{
			StartedAt:       startedAt.Format(time.RFC3339Nano),
			FinishedAt:      finishedAt.Format(time.RFC3339Nano),
			DurationMs:      res.DurationMs,
			ExitCode:        res.ExitCode,
			Status:          res.Status,
			Stdout:          res.Stdout,
			Stderr:          res.Stderr,
			StdoutTruncated: res.StdoutTruncated,
			StderrTruncated: res.StderrTruncated,
			StdoutSHA256:    res.StdoutSHA256,
			StderrSHA256:    res.StderrSHA256,
		}
	case "fs.read":
		var payload struct {
			Path     string `json:"path"`
			MaxBytes int    `json:"max_bytes"`
		}
		_ = json.Unmarshal(op.Payload, &payload)
		maxBytes := payload.MaxBytes
		if maxBytes <= 0 || maxBytes > a.cfg.MaxOutputBytes {
			maxBytes = a.cfg.MaxOutputBytes
		}

		res := executor.ReadFile(payload.Path, maxBytes)
		finishedAt = time.Now().UTC()
		rr = fileExecutionRecord(startedAt, finishedAt, res)
	case "fs.upload":
		rr = a.executeFileUpload(startedAt, c, op)
		finishedAt = time.Now().UTC()
	case "fs.download":
		rr = a.executeFileDownload(startedAt, requestID, op)
		finishedAt = time.Now().UTC()
	case "fs.patch_unified":
		var payload struct {
			Path string `json:"path"`
			Diff string `json:"diff"`
		}
		_ = json.Unmarshal(op.Payload, &payload)

		res := executor.PatchFile(payload.Path, payload.Diff)
		finishedAt = time.Now().UTC()
		rr = fileExecutionRecord(startedAt, finishedAt, res)
	case "conf.set":
		var payload struct {
			Path      string `json:"path"`
			Format    string `json:"format"`
			Key       string `json:"key"`
			Value     string `json:"value"`
			ValueType string `json:"value_type"`
			Backup    *bool  `json:"backup"`
			BackupDir string `json:"backup_dir"`
			Create    bool   `json:"create"`
		}
		_ = json.Unmarshal(op.Payload, &payload)
		backup := true
		if payload.Backup != nil {
			backup = *payload.Backup
		}
		res := executor.SetConfig(configedit.ConfigSet{
			Path:      payload.Path,
			Format:    payload.Format,
			Key:       payload.Key,
			Value:     payload.Value,
			ValueType: payload.ValueType,
			Backup:    backup,
			BackupDir: payload.BackupDir,
			Create:    payload.Create,
		})
		finishedAt = time.Now().UTC()
		rr = fileExecutionRecord(startedAt, finishedAt, res)
	default:
		finishedAt = time.Now().UTC()
		rr = &resultRecord{
			StartedAt:  startedAt.Format(time.RFC3339Nano),
			FinishedAt: finishedAt.Format(time.RFC3339Nano),
			DurationMs: finishedAt.Sub(startedAt).Milliseconds(),
			ExitCode:   -1,
			Status:     "FAILED",
			Stderr:     "OP_NOT_SUPPORTED",
		}
	}
	if op.Type == "cmd.run" {
		a.cleanupUploadForOp(op)
	}

	terminalStatus := rr.Status
	switch rr.Status {
	case "SUCCEEDED", "FAILED", "TIMED_OUT":
		// ok
	case "KILLED":
		// ok
	default:
		terminalStatus = "FAILED"
	}

	if a.st != nil && rr != nil {
		_ = a.st.UpdateRequestStatus(context.Background(), requestID, terminalStatus)
		_ = a.st.InsertExecution(context.Background(), store.Execution{
			RequestID:       requestID,
			StartedAt:       startedAt,
			FinishedAt:      finishedAt,
			DurationMs:      rr.DurationMs,
			ExitCode:        rr.ExitCode,
			Status:          terminalStatus,
			Stdout:          rr.Stdout,
			Stderr:          rr.Stderr,
			StdoutTruncated: rr.StdoutTruncated,
			StderrTruncated: rr.StderrTruncated,
			StdoutSHA256:    rr.StdoutSHA256,
			StderrSHA256:    rr.StderrSHA256,
		})
	}

	a.reqsMu.Lock()
	rec2, ok := a.reqs[requestID]
	if ok {
		rec2.Result = rr
		rec2.Status = terminalStatus
		a.reqs[requestID] = rec2
	}
	a.reqsMu.Unlock()

	a.hub.Publish(events.Event{
		Type:      "request.finished",
		RequestID: requestID,
		SessionID: c.SessionID,
		ClientID:  c.ClientID,
		Data: map[string]any{
			"status":    terminalStatus,
			"exit_code": rr.ExitCode,
		},
	})
}

// fileExecutionRecord preserves request-level timing while translating backend output.
func fileExecutionRecord(startedAt, finishedAt time.Time, res executor.Result) *resultRecord {
	return &resultRecord{
		StartedAt:  startedAt.Format(time.RFC3339Nano),
		FinishedAt: finishedAt.Format(time.RFC3339Nano),
		DurationMs: finishedAt.Sub(startedAt).Milliseconds(),
		ExitCode:   res.ExitCode, Status: res.Status,
		Stdout: res.Stdout, Stderr: res.Stderr,
		StdoutTruncated: res.StdoutTruncated, StderrTruncated: res.StderrTruncated,
		StdoutSHA256: res.StdoutSHA256, StderrSHA256: res.StderrSHA256,
	}
}

func (a *API) decideInternal(ctx context.Context, requestID string, decision string, c auth.Claims) error {
	return a.decideInternalWithSource(ctx, requestID, decision, c, nil, "tui")
}

func (a *API) decideInternalWithRule(ctx context.Context, requestID string, decision string, c auth.Claims, overrideRule *rules.Rule) error {
	var rs []rules.Rule
	if overrideRule != nil {
		rs = []rules.Rule{*overrideRule}
	}
	return a.decideInternalWithSource(ctx, requestID, decision, c, rs, "tui")
}

func (a *API) decideInternalWithRules(ctx context.Context, requestID string, decision string, c auth.Claims, overrideRules []rules.Rule) error {
	return a.decideInternalWithSource(ctx, requestID, decision, c, overrideRules, "tui")
}

func (a *API) decideInternalWithSource(ctx context.Context, requestID string, decision string, c auth.Claims, overrideRules []rules.Rule, decisionSource string) error {
	decision = strings.TrimSpace(decision)
	if decision == "" {
		return errors.New("BAD_REQUEST")
	}

	// Serialize with session.renew creation. A decision must not extend the
	// token between handleSessionRenew's expiry check and its prompt insert.
	// Lock order is renewMu -> reqsMu everywhere.
	a.renewMu.Lock()
	defer a.renewMu.Unlock()

	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	if !ok {
		a.reqsMu.Unlock()
		return errors.New("REQUEST_NOT_FOUND")
	}
	if rec.Status != "PENDING_APPROVAL" {
		a.reqsMu.Unlock()
		return errors.New("REQUEST_NOT_PENDING")
	}

	var op rules.Op
	_ = json.Unmarshal(rec.Op, &op)
	isSessionRenew := op.Type == "session.renew"
	if isSessionRenew {
		switch decision {
		case "ALLOW_ONCE", "ALLOW_SESSION", "ALLOW_ALWAYS", "ALLOW_RULE":
			// The only allow semantics for a renewal are "extend this
			// session". A reusable rule makes no sense and is not created.
			decision = "ALLOW_ONCE"
		case "DENY":
			// keep the denial
		default:
			a.reqsMu.Unlock()
			return errors.New("BAD_REQUEST")
		}
	}
	plan, err := application.PlanLocalDecision(op, rec.RiskFlags, decision, overrideRules, a.cfg.AllowAlwaysForDangerous)
	if err != nil {
		a.reqsMu.Unlock()
		return err
	}
	decision = plan.Action

	decidedAt := time.Now().UTC()
	now := decidedAt.Format(time.RFC3339Nano)
	dec := &decisionRecord{
		Decision:       decision,
		DecisionSource: decisionSource,
		DecidedAt:      now,
	}

	// Persist before publishing a decision, installing live rules or dispatching.
	if a.st != nil {
		var persistentRules []rules.Rule
		ruleID := ""
		if len(plan.Rules) > 0 {
			ruleID = plan.Rules[0].ID
		}
		if decision == "ALLOW_ALWAYS" {
			persistentRules = plan.Rules
		}
		if err := a.st.CommitPendingDecision(ctx, store.Decision{
			RequestID: requestID, Decision: decision, DecisionSource: decisionSource,
			DecidedAt: decidedAt, RuleID: ruleID,
		}, persistentRules); err != nil {
			a.reqsMu.Unlock()
			return fmt.Errorf("persist decision: %w", err)
		}
	}

	switch decision {
	case "DENY":
		rec.Status = "DENIED"
		rec.Decision = dec
		a.reqs[requestID] = rec
		a.reqsMu.Unlock()
		a.cleanupUploadForOp(op)
		if isSessionRenew {
			// Deny is final for this session: mark it ended (which also drops
			// its grants) so another renewal asks for a new pairing code.
			a.markSessionEnded(ctx, rec.SessionID)
		}

		denyData := map[string]any{
			"decision":        "DENY",
			"decision_source": decisionSource,
			"status":          "DENIED",
		}
		if isSessionRenew {
			denyData["session_renew"] = true
		}
		a.hub.Publish(events.Event{
			Type:      "request.decision",
			RequestID: requestID,
			SessionID: rec.SessionID,
			ClientID:  rec.ClientID,
			Data:      denyData,
		})
		return nil

	case "ALLOW_ONCE", "ALLOW_SESSION", "ALLOW_ALWAYS":
		createdRules := plan.Rules

		if isSessionRenew {
			// Keep reqsMu until the token is actually extended: the status poll
			// must not observe APPROVED before the token works.
			if _, err := a.tokens.ExtendSession(rec.SessionID, a.sessionTTL()); err != nil {
				a.markSessionEnded(ctx, rec.SessionID)
				failedAt := time.Now().UTC()
				if a.st != nil {
					_ = a.st.OverrideDecision(ctx, requestID, "DENIED", store.Decision{
						RequestID: requestID, Decision: "DENY", DecisionSource: decisionSource, DecidedAt: failedAt,
					})
				}
				rec.Status = "DENIED"
				rec.Decision = &decisionRecord{
					Decision: "DENY", DecisionSource: decisionSource, DecidedAt: failedAt.Format(time.RFC3339Nano),
				}
				a.reqs[requestID] = rec
				a.reqsMu.Unlock()
				a.hub.Publish(events.Event{
					Type: "request.decision", RequestID: requestID,
					SessionID: rec.SessionID, ClientID: rec.ClientID,
					Data: map[string]any{
						"decision": "DENY", "decision_source": decisionSource,
						"status": "DENIED", "session_renew": true,
					},
				})
				return fmt.Errorf("extend session: %w", err)
			}
			rec.Status = "APPROVED"
			rec.Decision = dec
			a.reqs[requestID] = rec
			a.reqsMu.Unlock()
			a.hub.Publish(events.Event{
				Type:      "request.decision",
				RequestID: requestID,
				SessionID: rec.SessionID,
				ClientID:  rec.ClientID,
				Data: map[string]any{
					"decision":        decision,
					"decision_source": decisionSource,
					"status":          "APPROVED",
					"session_renew":   true,
				},
			})
			return nil
		}

		rec.Status = "APPROVED"
		rec.Decision = dec
		a.reqs[requestID] = rec
		a.reqsMu.Unlock()

		if len(createdRules) > 0 {
			for _, createdRule := range createdRules {
				if decision == "ALLOW_SESSION" {
					a.rules.AddSession(c.SessionID, createdRule)
				} else if decision == "ALLOW_ALWAYS" {
					a.rules.AddAlways(createdRule)
				}
			}
		}

		a.hub.Publish(events.Event{
			Type:      "request.decision",
			RequestID: requestID,
			SessionID: c.SessionID,
			ClientID:  c.ClientID,
			Data: map[string]any{
				"decision":        decision,
				"decision_source": decisionSource,
				"status":          "APPROVED",
			},
		})

		go a.executeApprovedRequest(requestID, auth.Claims{SessionID: rec.SessionID, ClientID: rec.ClientID}, op)
		return nil
	default:
		a.reqsMu.Unlock()
		return errors.New("BAD_REQUEST")
	}
}

func (a *API) handleKill(w http.ResponseWriter, r *http.Request, c auth.Claims, requestID string) {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok || !canAccessRequest(c, rec) {
		// Do not reveal other clients' requests and never let one
		// agent kill another client's running request.
		writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "request not found", requestID)
		return
	}
	if err := a.killInternal(r.Context(), requestID, c); err != nil {
		if err.Error() == "REQUEST_NOT_FOUND" {
			writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "request not found", requestID)
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error(), requestID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func ruleFromOpExact(ruleID string, op rules.Op) (rules.Rule, bool) {
	return application.RuleFromOpExact(ruleID, op)
}

func riskFlags(op rules.Op) []string {
	return application.RiskFlags(op)
}

func isDangerous(flags []string) bool {
	return application.IsDangerous(flags)
}

func summarizeOp(rec requestRecord) string {
	var op rules.Op
	if err := json.Unmarshal(rec.Op, &op); err != nil {
		return rec.ID + " <invalid op>"
	}
	switch op.Type {
	case "cmd.run":
		var p struct {
			Argv []string `json:"argv"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if len(p.Argv) == 0 {
			return "cmd.run <empty argv>"
		}
		return "cmd.run " + strings.Join(p.Argv, " ")
	case "fs.read":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path != "" {
			return "fs.read " + p.Path
		}
		return "fs.read"
	case "fs.patch_unified":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path != "" {
			return "fs.patch_unified " + p.Path
		}
		return "fs.patch_unified"
	case "fs.upload", "fs.download":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path != "" {
			return op.Type + " " + p.Path
		}
		return op.Type
	case "conf.set":
		var p struct {
			Path string `json:"path"`
			Key  string `json:"key"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path != "" && p.Key != "" {
			return "conf.set " + p.Path + " " + p.Key
		}
		return "conf.set"
	case "session.renew":
		var p struct {
			PendingOp json.RawMessage `json:"pending_op"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if len(p.PendingOp) > 0 {
			var next struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(p.PendingOp, &next) == nil && next.Type != "" && next.Type != "session.renew" {
				return "session expired · next: " + summarizeOp(requestRecord{Op: p.PendingOp})
			}
		}
		return "session expired · extend to resume"
	default:
		return op.Type
	}
}

// canAccessRequest enforces token-role isolation: operator tokens audit
// everything, agent tokens only ever reach their own client's requests.
func canAccessRequest(c auth.Claims, rec requestRecord) bool {
	if c.IsOperator() {
		return true
	}
	return rec.ClientID == c.ClientID
}

func tuiDetails(rec requestRecord) string {
	return tuiDetailsWithRules(rec, nil)
}

func (a *API) tuiDetails(rec requestRecord) string {
	details := tuiDetailsWithRules(rec, a.rules)
	var op rules.Op
	if json.Unmarshal(rec.Op, &op) != nil || op.Type != "cmd.run" {
		return details
	}
	var payload struct {
		UploadID string `json:"stdin_upload_id"`
	}
	if json.Unmarshal(op.Payload, &payload) != nil || !validTransferID(payload.UploadID) {
		return details
	}
	content, err := os.ReadFile(a.uploadDataPath(payload.UploadID))
	if err != nil {
		return details + "\n  content: unavailable"
	}
	return details + "\n  content:\n" + escapeTUIViewText(string(content))
}

func tuiDetailsWithRules(rec requestRecord, engine *rules.Engine) string {
	var op rules.Op
	if err := json.Unmarshal(rec.Op, &op); err != nil {
		return ""
	}

	switch op.Type {
	case "cmd.run":
		var p struct {
			Argv        []string `json:"argv"`
			Cwd         string   `json:"cwd"`
			TimeoutSec  int      `json:"timeout_sec"`
			StdinSize   int64    `json:"stdin_size"`
			StdinSHA256 string   `json:"stdin_sha256"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if len(p.Argv) == 0 {
			return ""
		}
		var b strings.Builder
		b.WriteString("operation: RUN COMMAND\n")
		b.WriteString("effect: executes argv on the server\n")
		if p.Cwd != "" {
			fmt.Fprintf(&b, "cwd: %s\n", escapeTUIViewText(p.Cwd))
		}
		if p.TimeoutSec > 0 {
			fmt.Fprintf(&b, "timeout_sec: %d\n", p.TimeoutSec)
		}
		b.WriteString("argv:\n")
		for i, arg := range p.Argv {
			fmt.Fprintf(&b, "  [%d] %s\n", i, escapeTUIViewText(arg))
		}
		if p.StdinSHA256 != "" {
			b.WriteString("\nstdin:\n")
			fmt.Fprintf(&b, "  size: %d bytes\n", p.StdinSize)
			fmt.Fprintf(&b, "  sha256: %s\n", escapeTUIViewText(p.StdinSHA256))
		}
		if hints := commandReviewHints(p.Argv); len(hints) > 0 {
			fmt.Fprintf(&b, "\nreview_hints: %s", strings.Join(hints, ", "))
		}
		if engine != nil {
			if preview := commandAnalysisPreview(engine.Explain(rec.SessionID, op)); preview != "" {
				fmt.Fprintf(&b, "\n\ncommand_analysis:\n%s", preview)
			}
		}
		return strings.TrimRight(b.String(), "\n")
	case "fs.read":
		var p struct {
			Path     string `json:"path"`
			MaxBytes int    `json:"max_bytes"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path == "" {
			return ""
		}
		max := p.MaxBytes
		if max <= 0 || max > 4096 {
			max = 4096
		}
		preview := readPreview(p.Path, max)
		var b strings.Builder
		b.WriteString("operation: READ FILE\n")
		b.WriteString("effect: reads file content only\n")
		fmt.Fprintf(&b, "path: %s\n", escapeTUIViewText(p.Path))
		fmt.Fprintf(&b, "max_bytes: %d\n\n", max)
		b.WriteString("preview:\n")
		b.WriteString(escapeTUIViewText(preview))
		return strings.TrimRight(b.String(), "\n")
	case "fs.patch_unified":
		var p struct {
			Path string `json:"path"`
			Diff string `json:"diff"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path == "" && p.Diff == "" {
			return ""
		}
		var b strings.Builder
		b.WriteString("operation: PATCH FILE\n")
		b.WriteString("effect: applies unified diff to one file\n")
		if p.Path != "" {
			fmt.Fprintf(&b, "path: %s\n", escapeTUIViewText(p.Path))
		}
		if p.Diff != "" {
			b.WriteString("\ndiff:\n")
			b.WriteString(escapeTUIViewText(p.Diff))
		}
		return strings.TrimRight(b.String(), "\n")
	case "fs.upload":
		var p struct {
			Path   string `json:"path"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
			Mode   string `json:"mode"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path == "" {
			return ""
		}
		var b strings.Builder
		b.WriteString("operation: UPLOAD FILE\n")
		b.WriteString("effect: atomically writes uploaded content to the server\n")
		fmt.Fprintf(&b, "path: %s\n", escapeTUIViewText(p.Path))
		fmt.Fprintf(&b, "size: %d bytes\n", p.Size)
		fmt.Fprintf(&b, "sha256: %s\n", escapeTUIViewText(p.SHA256))
		if p.Mode != "" {
			fmt.Fprintf(&b, "mode: %s\n", escapeTUIViewText(p.Mode))
		} else {
			b.WriteString("mode: preserve existing; 0644 for new file\n")
		}
		return strings.TrimRight(b.String(), "\n")
	case "fs.download":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path == "" {
			return ""
		}
		return "operation: DOWNLOAD FILE\n" +
			"effect: reads a server file into an approved download snapshot\n" +
			"path: " + escapeTUIViewText(p.Path)
	case "conf.set":
		var p struct {
			Path      string `json:"path"`
			Format    string `json:"format"`
			Key       string `json:"key"`
			Value     string `json:"value"`
			ValueType string `json:"value_type"`
			Backup    *bool  `json:"backup"`
			BackupDir string `json:"backup_dir"`
			Create    bool   `json:"create"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		if p.Path == "" && p.Key == "" {
			return ""
		}
		backup := true
		if p.Backup != nil {
			backup = *p.Backup
		}
		var b strings.Builder
		b.WriteString("operation: SET CONFIG\n")
		if p.Create {
			b.WriteString("effect: updates one structured config key; creates the file with mode 0600 if missing\n")
		} else {
			b.WriteString("effect: updates one structured config key\n")
		}
		fmt.Fprintf(&b, "path: %s\n", escapeTUIViewText(p.Path))
		fmt.Fprintf(&b, "format: %s\n", escapeTUIViewText(p.Format))
		fmt.Fprintf(&b, "key: %s\n", escapeTUIViewText(p.Key))
		fmt.Fprintf(&b, "value_type: %s\n", escapeTUIViewText(p.ValueType))
		fmt.Fprintf(&b, "new: %s\n", escapeTUIViewText(p.Value))
		fmt.Fprintf(&b, "create_if_missing: %t\n", p.Create)
		fmt.Fprintf(&b, "backup: %t", backup)
		if p.BackupDir != "" {
			fmt.Fprintf(&b, "\nbackup_dir: %s", escapeTUIViewText(p.BackupDir))
		}
		return b.String()
	case "session.renew":
		var p struct {
			SessionID string          `json:"session_id"`
			ClientID  string          `json:"client_id"`
			ExpiredAt string          `json:"expired_at"`
			Role      string          `json:"role"`
			PendingOp json.RawMessage `json:"pending_op"`
		}
		_ = json.Unmarshal(op.Payload, &p)
		var b strings.Builder
		b.WriteString("operation: EXTEND SESSION\n")
		b.WriteString("effect: restores this agent session; its ALLOW_SESSION rules keep working\n")
		if p.ClientID != "" {
			fmt.Fprintf(&b, "client_id: %s\n", escapeTUIViewText(p.ClientID))
		}
		if p.SessionID != "" {
			fmt.Fprintf(&b, "session_id: %s\n", escapeTUIViewText(p.SessionID))
		}
		if p.Role != "" {
			fmt.Fprintf(&b, "role: %s\n", escapeTUIViewText(p.Role))
		}
		if p.ExpiredAt != "" {
			fmt.Fprintf(&b, "expired_at: %s\n", escapeTUIViewText(p.ExpiredAt))
		}
		if len(p.PendingOp) > 0 {
			var next rules.Op
			if json.Unmarshal(p.PendingOp, &next) == nil && next.Type != "" && next.Type != "session.renew" {
				b.WriteString("\nnext (not executed by Extend):\n  ")
				b.WriteString(escapeTUIViewText(summarizeOp(requestRecord{Op: p.PendingOp})))
				b.WriteByte('\n')
			}
		}
		b.WriteString("\napprove:\textends the session by the default TTL; no command runs")
		b.WriteString("\ndeny:\tends the session permanently; a new pairing code is required")
		return b.String()
	default:
		return ""
	}
}

func commandAnalysisPreview(explain rules.Explanation) string {
	if len(explain.Segments) == 0 {
		return ""
	}
	var b strings.Builder
	for _, segment := range explain.Segments {
		cmd := strings.Join(segment.Argv, " ")
		if cmd == "" {
			cmd = segment.SourceText
		}
		if cmd == "" {
			cmd = "<unknown>"
		}
		cmd = escapeTUIViewText(cmd)
		if segment.Allowed {
			fmt.Fprintf(&b, "[green]ALLOW[-] %s  matched=%s:%s\n", cmd, escapeTUIViewText(segment.Source), escapeTUIViewText(segment.RuleID))
			continue
		}
		reason := segment.Reason
		if reason == "" {
			reason = "no matching rule"
		}
		fmt.Fprintf(&b, "[red]BLOCK[-] %s  reason=%s\n", cmd, escapeTUIViewText(reason))
	}
	return strings.TrimRight(b.String(), "\n")
}

func escapeTUIViewText(text string) string {
	return strings.ReplaceAll(text, "]", "[]")
}

func commandReviewHints(argv []string) []string {
	text := strings.ToLower(strings.Join(argv, " "))
	terms := []string{"delete", "patch", "secret", "sudo", "ufw"}
	type hit struct {
		term string
		pos  int
	}
	var hits []hit
	for _, term := range terms {
		if pos := strings.Index(text, term); pos >= 0 {
			hits = append(hits, hit{term: term, pos: pos})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].pos < hits[j].pos })
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.term)
	}
	return out
}

func readPreview(path string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 1
	}
	f, err := os.Open(path)
	if err != nil {
		return "read error: " + err.Error()
	}
	defer f.Close()

	b, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if err != nil {
		return "read error: " + err.Error()
	}
	if len(b) == maxBytes {
		return string(b) + "\n...\n"
	}
	return string(b)
}

func (a *API) handleEventsWS(w http.ResponseWriter, r *http.Request) {
	claims, ok := a.mustAuth(w, r)
	if !ok {
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// MVP: we do not use Origin checks because deployments vary (ssh tunnels, tailscale).
		// If exposed publicly, rely on token + optional IP-lock.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	ctx := r.Context()
	ch, cancel := a.hub.Subscribe(64)
	defer cancel()

	for {
		select {
		case <-ctx.Done():
			return
		case e, ok := <-ch:
			if !ok {
				return
			}
			if !claims.IsOperator() && e.ClientID != "" && e.ClientID != claims.ClientID {
				// Agent tokens receive only their own client's events;
				// unattributed system events stay visible to everyone.
				continue
			}
			if !requestUnredacted(r) && e.Type == "request.output" {
				data := make(map[string]any, len(e.Data))
				for key, value := range e.Data {
					data[key] = value
				}
				if chunk, ok := data["chunk"].(string); ok {
					data["chunk"] = outputfilter.Redact(chunk)
				}
				e.Data = data
			}
			if err := wsjson.Write(ctx, conn, e); err != nil {
				return
			}
		}
	}
}

func (a *API) handleRequestByID(w http.ResponseWriter, r *http.Request, c auth.Claims) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/requests/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "request not found", "")
		return
	}
	id := parts[0]
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
			return
		}

		a.reqsMu.Lock()
		rec, ok := a.reqs[id]
		a.reqsMu.Unlock()
		if !ok || !canAccessRequest(c, rec) {
			// Do not reveal the existence of other clients' requests.
			writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "request not found", id)
			return
		}

		if !requestUnredacted(r) {
			rec = redactRequestRecord(rec)
		}
		writeJSON(w, http.StatusOK, rec)
		return
	}

	if len(parts) == 2 && parts[1] == "decision" {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
			return
		}
		// Agent bearer tokens confer no decision authority. Keep a rejecting
		// tombstone for legacy callers; trusted local TUI decisions are separate.
		writeError(w, http.StatusForbidden, "REMOTE_DECISION_DISABLED", "HTTP decisions are disabled; approve or deny in the server TUI", id)
		return
	}

	if len(parts) == 2 && parts[1] == "kill" {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
			return
		}
		a.handleKill(w, r, c, id)
		return
	}

	if len(parts) == 2 && parts[1] == "file" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
			return
		}
		a.handleRequestFile(w, r, c, id)
		return
	}

	if len(parts) == 3 && parts[1] == "logs" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
			return
		}
		a.handleRequestLog(w, r, c, id, parts[2])
		return
	}

	writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "request not found", id)
}

func (a *API) handleRequestLog(w http.ResponseWriter, r *http.Request, c auth.Claims, requestID string, stream string) {
	a.reqsMu.Lock()
	rec, ok := a.reqs[requestID]
	a.reqsMu.Unlock()
	if !ok || !canAccessRequest(c, rec) {
		writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "request not found", requestID)
		return
	}
	if stream == "live" {
		text, _ := a.GetLiveJobOutput(requestID)
		if requestUnredacted(r) {
			a.liveMu.Lock()
			if output := a.live[requestID]; output != nil {
				text = string(output.combined)
			}
			a.liveMu.Unlock()
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(text))
		return
	}
	if rec.Result == nil {
		writeError(w, http.StatusConflict, "REQUEST_NOT_FINISHED", "request has no result yet", requestID)
		return
	}

	var text string
	switch stream {
	case "stdout":
		text = rec.Result.Stdout
	case "stderr":
		text = rec.Result.Stderr
	default:
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "stream must be stdout or stderr", requestID)
		return
	}
	if !requestUnredacted(r) {
		text = outputfilter.Redact(text)
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, text)
}

func requestUnredacted(r *http.Request) bool {
	value := strings.TrimSpace(r.URL.Query().Get("unredacted"))
	return value == "1" || strings.EqualFold(value, "true")
}

func redactRequestRecord(rec requestRecord) requestRecord {
	if rec.Result == nil {
		return rec
	}
	result := *rec.Result
	result.Stdout = outputfilter.Redact(result.Stdout)
	result.Stderr = outputfilter.Redact(result.Stderr)
	rec.Result = &result
	return rec
}

type authHandler func(http.ResponseWriter, *http.Request, auth.Claims)

func (a *API) withAuth(next authHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := a.mustAuth(w, r)
		if !ok {
			return
		}
		next(w, r, claims)
	}
}

func (a *API) mustAuth(w http.ResponseWriter, r *http.Request) (auth.Claims, bool) {
	tok := bearerToken(r.Header.Get("Authorization"))
	if tok == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing bearer token", "")
		return auth.Claims{}, false
	}
	claims, err := a.tokens.Verify(tok)
	if err != nil {
		if errors.Is(err, auth.ErrSessionExpired) {
			if expiredClaims, expired, inspectErr := a.tokens.Inspect(tok); inspectErr == nil && expired && a.sessionEnded(r.Context(), expiredClaims.SessionID) {
				writeError(w, http.StatusForbidden, "SESSION_ENDED", "session was ended; pair a new client", "")
				return auth.Claims{}, false
			}
		}
		code, status := mapAuthErr(err)
		writeError(w, status, code, code, "")
		return auth.Claims{}, false
	}
	return claims, true
}

func mapPairingErr(err error) (code string, status int) {
	switch {
	case errors.Is(err, auth.ErrPairingCodeInvalid):
		return "PAIRING_CODE_INVALID", http.StatusForbidden
	case errors.Is(err, auth.ErrPairingCodeExpired):
		return "PAIRING_CODE_EXPIRED", http.StatusForbidden
	case errors.Is(err, auth.ErrPairingCodeUsed):
		return "PAIRING_CODE_USED", http.StatusForbidden
	case errors.Is(err, auth.ErrPairingCodeLocked):
		return "PAIRING_CODE_LOCKED", http.StatusForbidden
	default:
		return "FORBIDDEN", http.StatusForbidden
	}
}

func mapAuthErr(err error) (code string, status int) {
	switch {
	case errors.Is(err, auth.ErrUnauthorized):
		return "UNAUTHORIZED", http.StatusUnauthorized
	case errors.Is(err, auth.ErrSessionExpired):
		return "SESSION_EXPIRED", http.StatusUnauthorized
	default:
		return "UNAUTHORIZED", http.StatusUnauthorized
	}
}

func bearerToken(v string) string {
	v = strings.TrimSpace(v)
	const p = "Bearer "
	if len(v) < len(p) {
		return ""
	}
	// constant-time prefix compare.
	if subtle.ConstantTimeCompare([]byte(v[:len(p)]), []byte(p)) != 1 {
		return ""
	}
	return strings.TrimSpace(v[len(p):])
}

// remoteIP returns the client IP for IP-locking purposes. Over a unix socket
// (the facade->pipeline hop) every connection shares the same peer address, so
// the facade-forwarded X-Forwarded-For value is used instead. Direct TCP
// connections ignore forwarded headers entirely: a client cannot spoof its IP.
func remoteIP(r *http.Request) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	if _, _, err := net.SplitHostPort(remote); err != nil && isUnixRemoteAddr(remote) {
		if xf := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xf != "" {
			if i := strings.IndexByte(xf, ','); i >= 0 {
				xf = xf[:i]
			}
			if ip := strings.TrimSpace(xf); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	return host
}

func isUnixRemoteAddr(remote string) bool {
	return remote == "@" || strings.HasPrefix(remote, "/") || strings.HasPrefix(remote, "@")
}

func decodeJSON(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error(), "")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	RequestID string         `json:"request_id,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

func writeError(w http.ResponseWriter, status int, code, msg, requestID string) {
	writeJSON(w, status, errorEnvelope{Error: errorBody{Code: code, Message: msg, RequestID: requestID}})
}
