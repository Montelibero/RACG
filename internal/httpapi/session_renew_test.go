package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/itolstov/racg/internal/auth"
	"github.com/itolstov/racg/internal/config"
	"github.com/itolstov/racg/internal/store"
)

func newRenewTestAPI(t *testing.T) (*API, *auth.FakeClock) {
	t.Helper()
	cfg := config.Defaults()
	clk := auth.NewFakeClock(time.Unix(1000, 0).UTC())
	pair := auth.NewPairing(6, 3*time.Minute, clk)
	tm := auth.NewTokenManager(clk)
	return New(cfg, WithPairing(pair), WithTokenManager(tm)), clk
}

func serveRenew(t *testing.T, api *API, method, path, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://example"+path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rw := httptest.NewRecorder()
	api.Handler().ServeHTTP(rw, req)
	return rw
}

func startRenewal(t *testing.T, api *API, token string) string {
	t.Helper()
	rw := serveRenew(t, api, http.MethodPost, "/v1/session/renew", token, nil)
	if rw.Code != http.StatusOK {
		t.Fatalf("renew status=%d body=%s", rw.Code, rw.Body.String())
	}
	var out struct {
		RequestID string `json:"request_id"`
		Status    string `json:"status"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode renew: %v", err)
	}
	if out.RequestID == "" || out.Status != "PENDING_APPROVAL" {
		t.Fatalf("renew response=%+v", out)
	}
	return out.RequestID
}

func TestSessionRenewPersistsAcrossRehydrateAndDenyEndsSession(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults()
	cfg.DBPath = filepath.Join(t.TempDir(), "racg.db")
	clk := auth.NewFakeClock(time.Unix(1000, 0).UTC())
	pair := auth.NewPairing(6, 3*time.Minute, clk)
	tm := auth.NewTokenManager(clk)

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := st.InsertSession(ctx, store.Session{ID: "sess-store", StartedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	api := New(cfg, WithStore(st), WithPairing(pair), WithTokenManager(tm))
	token, _ := tm.Issue("sess-store", "agent-store", time.Minute)
	clk.Advance(2 * time.Minute)
	renewalID := startRenewal(t, api, token)
	if _, err := st.GetRequest(ctx, renewalID); err != nil {
		t.Fatalf("renewal must be persisted: %v", err)
	}

	// A restart rehydrates the pending prompt.
	api2 := New(cfg, WithStore(st), WithPairing(pair), WithTokenManager(tm))
	if err := api2.RehydrateFromStore(ctx); err != nil {
		t.Fatalf("rehydrate: %v", err)
	}
	found := false
	for _, p := range api2.ListPendingForTUI() {
		if p.ID == renewalID && p.IsSessionRenew {
			found = true
		}
	}
	if !found {
		t.Fatalf("renewal missing after rehydrate")
	}

	if err := api2.DecideForTUI(renewalID, "DENY"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	sess, err := st.GetSession(ctx, "sess-store")
	if err != nil || sess.EndedAt == nil {
		t.Fatalf("denied session must be ended in the store: sess=%+v err=%v", sess, err)
	}
	rw := serveRenew(t, api2, http.MethodPost, "/v1/session/renew", token, nil)
	if rw.Code != http.StatusForbidden || !strings.Contains(rw.Body.String(), "SESSION_RENEW_DENIED") {
		t.Fatalf("renew after persisted deny=%d body=%s", rw.Code, rw.Body.String())
	}
}

func TestAgentCannotCreateSessionRenewOp(t *testing.T) {
	api, _ := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-live", "agent-live", time.Hour)
	rw := serveRenew(t, api, http.MethodPost, "/v1/requests", token, []byte(`{"op":{"type":"session.renew","payload":{}}}`))
	if rw.Code != http.StatusBadRequest || !strings.Contains(rw.Body.String(), "server-issued") {
		t.Fatalf("agent renewal status=%d body=%s", rw.Code, rw.Body.String())
	}
}

func TestSessionRenewExtendsSameSession(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-renew", "agent-1", time.Minute)
	clk.Advance(2 * time.Minute)

	// The expired token cannot create operations.
	if rw := serveRenew(t, api, http.MethodPost, "/v1/requests", token, []byte(`{"op":{"type":"cmd.run","payload":{"argv":["true"]}}}`)); rw.Code != http.StatusUnauthorized {
		t.Fatalf("expired create status=%d body=%s", rw.Code, rw.Body.String())
	}

	renewalID := startRenewal(t, api, token)

	// A renewal is one pending prompt, and a second call deduplicates.
	if again := startRenewal(t, api, token); again != renewalID {
		t.Fatalf("renew dedupe=%q want %q", again, renewalID)
	}
	pending := api.ListPendingForTUI()
	if len(pending) != 1 || !pending[0].IsSessionRenew {
		t.Fatalf("pending=%+v", pending)
	}
	if !strings.Contains(pending[0].Summary, "session expired") {
		t.Fatalf("summary=%q", pending[0].Summary)
	}

	rw := serveRenew(t, api, http.MethodGet, "/v1/session/renewal/"+renewalID, token, nil)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "PENDING_APPROVAL") {
		t.Fatalf("renewal status=%d body=%s", rw.Code, rw.Body.String())
	}

	if err := api.DecideForTUI(renewalID, "ALLOW_ONCE"); err != nil {
		t.Fatalf("extend: %v", err)
	}

	// The same token is valid again, with the same session id.
	me := serveRenew(t, api, http.MethodGet, "/v1/session/me", token, nil)
	if me.Code != http.StatusOK {
		t.Fatalf("me after extend status=%d body=%s", me.Code, me.Body.String())
	}
	var meBody struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(me.Body.Bytes(), &meBody)
	if meBody.SessionID != "sess-renew" {
		t.Fatalf("session_id=%q", meBody.SessionID)
	}

	rw = serveRenew(t, api, http.MethodGet, "/v1/session/renewal/"+renewalID, token, nil)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "APPROVED") {
		t.Fatalf("renewal after approve=%d body=%s", rw.Code, rw.Body.String())
	}
	if pending := api.ListPendingForTUI(); len(pending) != 0 {
		t.Fatalf("pending after extend=%+v", pending)
	}
	if jobs := api.ListJobsForTUI(true); len(jobs) != 0 {
		t.Fatalf("renewal must not become a job: %+v", jobs)
	}
}

func TestSessionRenewShowsPendingOperation(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-next", "agent-next", time.Minute)
	clk.Advance(2 * time.Minute)

	body := []byte(`{"pending_op":{"type":"cmd.run","payload":{"argv":["systemctl","restart","nginx"]}}}`)
	rw := serveRenew(t, api, http.MethodPost, "/v1/session/renew", token, body)
	if rw.Code != http.StatusOK {
		t.Fatalf("renew status=%d body=%s", rw.Code, rw.Body.String())
	}
	var out struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rw.Body.Bytes(), &out)
	info, ok := api.GetRequestInfoForTUI(out.RequestID)
	if !ok || !info.IsSessionRenew {
		t.Fatalf("renewal info=%+v ok=%v", info, ok)
	}
	for _, want := range []string{"next (not executed by Extend)", "systemctl restart nginx"} {
		if !strings.Contains(info.Details, want) {
			t.Fatalf("details missing %q:\n%s", want, info.Details)
		}
	}
	if !strings.Contains(info.Summary, "next: cmd.run systemctl restart nginx") {
		t.Fatalf("summary=%q", info.Summary)
	}
}

func TestSessionRenewReturnsActiveForLiveSession(t *testing.T) {
	api, _ := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-live", "agent-live", time.Hour)

	rw := serveRenew(t, api, http.MethodPost, "/v1/session/renew", token, nil)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "ACTIVE") {
		t.Fatalf("live renew=%d body=%s", rw.Code, rw.Body.String())
	}
	if pending := api.ListPendingForTUI(); len(pending) != 0 {
		t.Fatalf("active session must not create a prompt: %+v", pending)
	}
}

func TestSessionRenewRejectsUnknownToken(t *testing.T) {
	api, _ := newRenewTestAPI(t)
	rw := serveRenew(t, api, http.MethodPost, "/v1/session/renew", "not-a-token", nil)
	if rw.Code != http.StatusUnauthorized || !strings.Contains(rw.Body.String(), "UNAUTHORIZED") {
		t.Fatalf("unknown renew=%d body=%s", rw.Code, rw.Body.String())
	}
	if pending := api.ListPendingForTUI(); len(pending) != 0 {
		t.Fatalf("unknown token must not create a prompt: %+v", pending)
	}
}

func TestSessionRenewDeduplicatesConcurrentRequests(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-race", "agent-race", time.Minute)
	clk.Advance(2 * time.Minute)

	type result struct {
		code int
		id   string
		body string
	}
	const callers = 8
	results := make(chan result, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "http://example/v1/session/renew", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rw := httptest.NewRecorder()
			api.Handler().ServeHTTP(rw, req)
			var out struct {
				RequestID string `json:"request_id"`
			}
			_ = json.Unmarshal(rw.Body.Bytes(), &out)
			results <- result{code: rw.Code, id: out.RequestID, body: rw.Body.String()}
		}()
	}
	wg.Wait()
	close(results)

	ids := map[string]bool{}
	for r := range results {
		if r.code != http.StatusOK || r.id == "" {
			t.Fatalf("concurrent renew code=%d id=%q body=%s", r.code, r.id, r.body)
		}
		ids[r.id] = true
	}
	if len(ids) != 1 {
		t.Fatalf("created %d renewal requests, want 1: %+v", len(ids), ids)
	}
	if pending := api.ListPendingForTUI(); len(pending) != 1 {
		t.Fatalf("pending=%d want 1", len(pending))
	}
}

func TestPhoneSessionExtendCompletesPendingRenewal(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-phone", "agent-phone", time.Minute)
	clk.Advance(2 * time.Minute)

	renewalID := startRenewal(t, api, token)
	if _, err := api.tokens.ExtendSession("sess-phone", time.Hour); err != nil {
		t.Fatalf("phone extend: %v", err)
	}
	api.approvePendingRenewal(context.Background(), "sess-phone", "approver:test:session-extend")

	rw := serveRenew(t, api, http.MethodGet, "/v1/session/renewal/"+renewalID, token, nil)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "APPROVED") {
		t.Fatalf("renewal after phone extend=%d body=%s", rw.Code, rw.Body.String())
	}
	if pending := api.ListPendingForTUI(); len(pending) != 0 {
		t.Fatalf("pending after phone extend=%+v", pending)
	}
}

func TestSessionRenewDenyIsFinal(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-deny", "agent-deny", time.Minute)

	create := []byte(`{"op":{"type":"cmd.run","payload":{"argv":["echo","deny"]}}}`)
	rw := serveRenew(t, api, http.MethodPost, "/v1/requests", token, create)
	if rw.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rw.Code, rw.Body.String())
	}
	var created struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rw.Body.Bytes(), &created)
	if err := api.DecideForTUI(created.RequestID, "ALLOW_SESSION"); err != nil {
		t.Fatalf("allow session: %v", err)
	}
	waitRequestTerminalForTest(t, api, token, created.RequestID)
	if len(api.ListSessionRulesForTUI()) == 0 {
		t.Fatalf("session rule was not created")
	}

	clk.Advance(2 * time.Minute)
	renewalID := startRenewal(t, api, token)
	if err := api.DecideForTUI(renewalID, "DENY"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if rules := api.ListSessionRulesForTUI(); len(rules) != 0 {
		t.Fatalf("deny must drop session rules: %+v", rules)
	}

	rw = serveRenew(t, api, http.MethodGet, "/v1/session/renewal/"+renewalID, token, nil)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "DENIED") {
		t.Fatalf("renewal after deny=%d body=%s", rw.Code, rw.Body.String())
	}
	// A later attempt must not resurrect the session; it requires a new
	// pairing code.
	rw = serveRenew(t, api, http.MethodPost, "/v1/session/renew", token, nil)
	if rw.Code != http.StatusForbidden || !strings.Contains(rw.Body.String(), "SESSION_RENEW_DENIED") {
		t.Fatalf("renew after deny=%d body=%s", rw.Code, rw.Body.String())
	}
	if _, err := api.tokens.Verify(token); err != auth.ErrSessionExpired {
		t.Fatalf("token after deny: %v", err)
	}
}

func TestSessionRenewKeepsSessionRules(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-rules", "agent-rules", time.Minute)

	create := []byte(`{"op":{"type":"cmd.run","payload":{"argv":["echo","renew"]}}}`)
	rw := serveRenew(t, api, http.MethodPost, "/v1/requests", token, create)
	if rw.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rw.Code, rw.Body.String())
	}
	var created struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rw.Body.Bytes(), &created)
	if err := api.DecideForTUI(created.RequestID, "ALLOW_SESSION"); err != nil {
		t.Fatalf("allow session: %v", err)
	}
	waitRequestTerminalForTest(t, api, token, created.RequestID)

	// Idle past the session TTL. Auto-rules must stop; the next request cannot
	// even be created until the operator extends the session.
	clk.Advance(2 * time.Minute)
	if rw := serveRenew(t, api, http.MethodPost, "/v1/requests", token, create); rw.Code != http.StatusUnauthorized {
		t.Fatalf("expired create status=%d body=%s", rw.Code, rw.Body.String())
	}
	renewalID := startRenewal(t, api, token)
	if err := api.DecideForTUI(renewalID, "ALLOW_ONCE"); err != nil {
		t.Fatalf("extend: %v", err)
	}

	// Same session id and rule engine state: the reused rule auto-approves.
	rw = serveRenew(t, api, http.MethodPost, "/v1/requests", token, create)
	if rw.Code != http.StatusOK {
		t.Fatalf("create after extend status=%d body=%s", rw.Code, rw.Body.String())
	}
	var after struct {
		RequestID string `json:"request_id"`
		Status    string `json:"status"`
	}
	_ = json.Unmarshal(rw.Body.Bytes(), &after)
	if after.Status != "APPROVED" {
		t.Fatalf("after renewal status=%q body=%s", after.Status, rw.Body.String())
	}
}

func TestRevokeSessionDeniesPendingRenewal(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-revoke", "agent-revoke", time.Minute)
	clk.Advance(2 * time.Minute)

	renewalID := startRenewal(t, api, token)
	api.revokeSession(context.Background(), "sess-revoke", "test")

	info, ok := api.GetRequestInfoForTUI(renewalID)
	if !ok || info.Status != "DENIED" {
		t.Fatalf("renewal after revoke=%+v ok=%v", info, ok)
	}
	if pending := api.ListPendingForTUI(); len(pending) != 0 {
		t.Fatalf("pending after revoke=%+v", pending)
	}
	if _, err := api.tokens.Verify(token); err != auth.ErrUnauthorized {
		t.Fatalf("revoked token: %v", err)
	}
}

func TestSessionRenewFailureAfterTokenRevokeClosesCard(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-lost", "agent-lost", time.Minute)
	clk.Advance(2 * time.Minute)

	renewalID := startRenewal(t, api, token)
	api.tokens.RevokeSession("sess-lost")
	if err := api.DecideForTUI(renewalID, "ALLOW_ONCE"); err == nil {
		t.Fatalf("expected extension failure")
	}
	info, ok := api.GetRequestInfoForTUI(renewalID)
	if !ok || info.Status != "DENIED" {
		t.Fatalf("failed renewal card=%+v ok=%v", info, ok)
	}
	if pending := api.ListPendingForTUI(); len(pending) != 0 {
		t.Fatalf("failed renewal must leave pending list: %+v", pending)
	}
	if !api.sessionEnded(context.Background(), "sess-lost") {
		t.Fatalf("failed extension must end the session")
	}
}

func TestSessionRenewalStatusIsScopedToOwningSession(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	owner, _ := api.tokens.Issue("sess-owner", "agent-owner", time.Minute)
	other, _ := api.tokens.Issue("sess-other", "agent-other", time.Hour)
	clk.Advance(2 * time.Minute)

	renewalID := startRenewal(t, api, owner)
	rw := serveRenew(t, api, http.MethodGet, "/v1/session/renewal/"+renewalID, other, nil)
	if rw.Code != http.StatusNotFound {
		t.Fatalf("foreign renewal status=%d body=%s", rw.Code, rw.Body.String())
	}
}

func TestSessionRenewRejectsUnknownDecision(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-bad-decision", "agent-bad", time.Minute)
	clk.Advance(2 * time.Minute)

	renewalID := startRenewal(t, api, token)
	if err := api.DecideForTUI(renewalID, "deny"); err == nil || err.Error() != "BAD_REQUEST" {
		t.Fatalf("unknown decision error=%v", err)
	}
	info, ok := api.GetRequestInfoForTUI(renewalID)
	if !ok || info.Status != "PENDING_APPROVAL" {
		t.Fatalf("request must stay pending=%+v ok=%v", info, ok)
	}
	if _, err := api.tokens.Verify(token); err != auth.ErrSessionExpired {
		t.Fatalf("unknown decision must not extend the token: %v", err)
	}
}

func TestSessionRenewalStatusSurvivesDeniedRestart(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults()
	cfg.DBPath = filepath.Join(t.TempDir(), "racg.db")
	clk := auth.NewFakeClock(time.Unix(1000, 0).UTC())
	pair := auth.NewPairing(6, 3*time.Minute, clk)
	tm := auth.NewTokenManager(clk)

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := st.InsertSession(ctx, store.Session{ID: "sess-denied-restart", StartedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	api := New(cfg, WithStore(st), WithPairing(pair), WithTokenManager(tm))
	token, _ := tm.Issue("sess-denied-restart", "agent-denied", time.Minute)
	clk.Advance(2 * time.Minute)
	renewalID := startRenewal(t, api, token)
	if err := api.DecideForTUI(renewalID, "DENY"); err != nil {
		t.Fatalf("deny: %v", err)
	}

	// Rehydrate only loads pending/approved requests; the DENIED row is gone
	// from memory, but the ended session must still answer DENIED.
	api2 := New(cfg, WithStore(st), WithPairing(pair), WithTokenManager(tm))
	if err := api2.RehydrateFromStore(ctx); err != nil {
		t.Fatalf("rehydrate: %v", err)
	}
	rw := serveRenew(t, api2, http.MethodGet, "/v1/session/renewal/"+renewalID, token, nil)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "DENIED") {
		t.Fatalf("denied renewal after restart=%d body=%s", rw.Code, rw.Body.String())
	}
}

func TestSessionRenewExtendFailureRollsBackDecisionInStore(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults()
	cfg.DBPath = filepath.Join(t.TempDir(), "racg.db")
	clk := auth.NewFakeClock(time.Unix(1000, 0).UTC())
	pair := auth.NewPairing(6, 3*time.Minute, clk)
	tm := auth.NewTokenManager(clk)

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := st.InsertSession(ctx, store.Session{ID: "sess-rollback", StartedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	api := New(cfg, WithStore(st), WithPairing(pair), WithTokenManager(tm))
	token, _ := tm.Issue("sess-rollback", "agent-rollback", time.Minute)
	clk.Advance(2 * time.Minute)
	renewalID := startRenewal(t, api, token)

	// Commit succeeds, then the extension cannot find the token.
	tm.RevokeSession("sess-rollback")
	if err := api.DecideForTUI(renewalID, "ALLOW_ONCE"); err == nil {
		t.Fatalf("expected extension failure")
	}
	request, err := st.GetRequest(ctx, renewalID)
	if err != nil || request.Status != "DENIED" {
		t.Fatalf("request after rollback=%+v err=%v", request, err)
	}
	decision, err := st.GetDecision(ctx, renewalID)
	if err != nil || decision.Decision != "DENY" {
		t.Fatalf("decision after rollback=%+v err=%v", decision, err)
	}
	if pending := api.ListPendingForTUI(); len(pending) != 0 {
		t.Fatalf("pending after rollback=%+v", pending)
	}
}

func TestSessionRenewalStatusUnknownIDWithoutStoreIs404(t *testing.T) {
	api, _ := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-unknown-id", "agent-unknown-id", time.Hour)
	rw := serveRenew(t, api, http.MethodGet, "/v1/session/renewal/not-a-request", token, nil)
	if rw.Code != http.StatusNotFound {
		t.Fatalf("unknown renewal id status=%d body=%s", rw.Code, rw.Body.String())
	}
}

func TestEndedSessionRejectsNormalAuth(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-ended-auth", "agent-ended", time.Minute)
	clk.Advance(2 * time.Minute)
	renewalID := startRenewal(t, api, token)
	if err := api.DecideForTUI(renewalID, "DENY"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	rw := serveRenew(t, api, http.MethodGet, "/v1/session/me", token, nil)
	if rw.Code != http.StatusForbidden || !strings.Contains(rw.Body.String(), "SESSION_ENDED") {
		t.Fatalf("ended auth status=%d body=%s", rw.Code, rw.Body.String())
	}
}

func TestSessionRenewRepeatsAfterSecondExpiry(t *testing.T) {
	api, clk := newRenewTestAPI(t)
	token, _ := api.tokens.Issue("sess-repeat", "agent-repeat", time.Minute)
	clk.Advance(2 * time.Minute)

	first := startRenewal(t, api, token)
	if err := api.DecideForTUI(first, "ALLOW_ONCE"); err != nil {
		t.Fatalf("first extend: %v", err)
	}
	// The default server TTL is 8 hours. Idle past it again.
	clk.Advance(9 * time.Hour)
	second := startRenewal(t, api, token)
	if second == first {
		t.Fatalf("second expiry reused the old renewal id %q", second)
	}
	if pending := api.ListPendingForTUI(); len(pending) != 1 || pending[0].ID != second {
		t.Fatalf("pending after second expiry=%+v", pending)
	}
}

func TestSessionRenewalStatusRehydratesPendingFromStore(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults()
	cfg.DBPath = filepath.Join(t.TempDir(), "racg.db")
	clk := auth.NewFakeClock(time.Unix(1000, 0).UTC())
	pair := auth.NewPairing(6, 3*time.Minute, clk)
	tm := auth.NewTokenManager(clk)

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := st.InsertSession(ctx, store.Session{ID: "sess-rehydrate", StartedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	api := New(cfg, WithStore(st), WithPairing(pair), WithTokenManager(tm))
	token, _ := tm.Issue("sess-rehydrate", "agent-rehydrate", time.Minute)
	clk.Advance(2 * time.Minute)
	renewalID := startRenewal(t, api, token)

	// A fresh API without RehydrateFromStore has the pending row only in SQLite.
	api2 := New(cfg, WithStore(st), WithPairing(pair), WithTokenManager(tm))
	rw := serveRenew(t, api2, http.MethodGet, "/v1/session/renewal/"+renewalID, token, nil)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "PENDING_APPROVAL") {
		t.Fatalf("rehydrated status=%d body=%s", rw.Code, rw.Body.String())
	}
	pending := api2.ListPendingForTUI()
	if len(pending) != 1 || pending[0].ID != renewalID {
		t.Fatalf("pending after on-demand rehydrate=%+v", pending)
	}
}
