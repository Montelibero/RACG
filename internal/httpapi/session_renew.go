package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/itolstov/racg/internal/events"
	"github.com/itolstov/racg/internal/rules"
	"github.com/itolstov/racg/internal/store"
)

// handleSessionRenew turns an expired-but-known bearer token into a pending
// session.renew request. The agent cannot approve it: the operator extends the
// session from the TUI or an enrolled approver device.
func (a *API) handleSessionRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
		return
	}

	tok := bearerToken(r.Header.Get("Authorization"))
	if tok == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing bearer token", "")
		return
	}
	// The agent may attach the operation it was about to submit. It is
	// display context only: Extend never runs it.
	var input struct {
		PendingOp json.RawMessage `json:"pending_op"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024+1)).Decode(&input)
	}
	pendingOp := json.RawMessage(nil)
	if len(input.PendingOp) > 0 && len(input.PendingOp) <= 64*1024 && json.Valid(input.PendingOp) {
		pendingOp = input.PendingOp
	}

	a.renewMu.Lock()
	defer a.renewMu.Unlock()

	claims, expired, err := a.tokens.Inspect(tok)
	if err != nil {
		code, status := mapAuthErr(err)
		writeError(w, status, code, "session is no longer renewable; pair a new client", "")
		return
	}
	if !expired {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ACTIVE"})
		return
	}
	if a.sessionEnded(r.Context(), claims.SessionID) {
		writeError(w, http.StatusForbidden, "SESSION_RENEW_DENIED", "session was ended; pair a new client", "")
		return
	}
	if id := a.pendingRenewalID(claims.SessionID); id != "" {
		writeJSON(w, http.StatusOK, map[string]any{"request_id": id, "status": "PENDING_APPROVAL"})
		return
	}

	payloadFields := map[string]any{
		"session_id": claims.SessionID,
		"client_id":  claims.ClientID,
		"role":       claims.Role,
		"expired_at": claims.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	if len(pendingOp) > 0 {
		payloadFields["pending_op"] = pendingOp
	}
	payload, _ := json.Marshal(payloadFields)
	op := rules.Op{Type: "session.renew", Payload: payload}
	createdAt := time.Now().UTC()
	rec := requestRecord{
		ID:        uuid.NewString(),
		Status:    "PENDING_APPROVAL",
		Op:        mustJSON(op),
		RiskFlags: nil,
		SessionID: claims.SessionID,
		ClientID:  claims.ClientID,
		CreatedAt: createdAt.Format(time.RFC3339Nano),
	}

	if a.st != nil {
		if err := a.st.InsertRequest(r.Context(), store.Request{
			ID:            rec.ID,
			SessionID:     rec.SessionID,
			ClientID:      rec.ClientID,
			Status:        rec.Status,
			OpJSON:        string(rec.Op),
			RiskFlagsJSON: "[]",
			CreatedAt:     createdAt,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error(), "")
			return
		}
	}

	a.reqsMu.Lock()
	a.reqs[rec.ID] = rec
	a.reqsMu.Unlock()

	a.hub.Publish(events.Event{
		Type:      "request.created",
		RequestID: rec.ID,
		SessionID: rec.SessionID,
		ClientID:  rec.ClientID,
		Data:      map[string]any{"status": rec.Status, "session_renew": true},
	})

	writeJSON(w, http.StatusOK, map[string]any{"request_id": rec.ID, "status": rec.Status})
}

// handleSessionRenewalStatus lets the agent poll its renewal request with the
// same (expired) bearer token. The request is visible only to the session that
// created it.
func (a *API) handleSessionRenewalStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/session/renewal/"), "/")
	if id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "renewal request not found", id)
		return
	}

	tok := bearerToken(r.Header.Get("Authorization"))
	if tok == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing bearer token", "")
		return
	}
	claims, expired, err := a.tokens.Inspect(tok)
	if err != nil {
		code, status := mapAuthErr(err)
		writeError(w, status, code, "session is no longer renewable; pair a new client", "")
		return
	}

	a.reqsMu.Lock()
	rec, ok := a.reqs[id]
	a.reqsMu.Unlock()
	if !ok {
		// Terminal renewals are not rehydrated into memory. Answer from the
		// store, and never invent a denial for an unknown id.
		if a.st == nil {
			writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "renewal request not found", id)
			return
		}
		stored, err := a.st.GetRequest(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "renewal request not found", id)
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL", err.Error(), id)
			return
		}
		if stored.SessionID != claims.SessionID {
			writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "renewal request not found", id)
			return
		}
		var storedOp rules.Op
		if json.Unmarshal([]byte(stored.OpJSON), &storedOp) != nil || storedOp.Type != "session.renew" {
			writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "renewal request not found", id)
			return
		}
		status := stored.Status
		switch status {
		case "APPROVED":
			// keep APPROVED
		case "DENIED", "KILLED", "CANCELED":
			status = "DENIED"
		case "PENDING_APPROVAL":
			if a.sessionEnded(r.Context(), claims.SessionID) {
				status = "DENIED"
				break
			}
			if !expired {
				// The session was extended out of band (phone list) while the
				// prompt was still pending.
				_ = a.st.CommitPendingDecision(r.Context(), store.Decision{
					RequestID: id, Decision: "ALLOW_ONCE", DecisionSource: "session-extend", DecidedAt: time.Now().UTC(),
				}, nil)
				status = "APPROVED"
				break
			}
			// Rehydrate on demand: a pending prompt missing from memory would
			// never reach the TUI/phone, leaving the CLI waiting for timeout.
			rec := requestRecord{
				ID:        stored.ID,
				Status:    stored.Status,
				Op:        json.RawMessage(stored.OpJSON),
				SessionID: stored.SessionID,
				ClientID:  stored.ClientID,
				CreatedAt: stored.CreatedAt.UTC().Format(time.RFC3339Nano),
			}
			_ = json.Unmarshal([]byte(stored.RiskFlagsJSON), &rec.RiskFlags)
			a.reqsMu.Lock()
			if _, exists := a.reqs[rec.ID]; !exists {
				a.reqs[rec.ID] = rec
			}
			a.reqsMu.Unlock()
		default:
			writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "renewal request not found", id)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"request_id": id, "status": status})
		return
	}
	if rec.SessionID != claims.SessionID || requestOpType(rec) != "session.renew" {
		writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "renewal request not found", id)
		return
	}
	status := rec.Status
	if status == "PENDING_APPROVAL" && !expired {
		// The operator extended the session from the phone list; finish the
		// prompt instead of making the CLI wait for its timeout.
		if a.approvePendingRenewal(r.Context(), rec.SessionID, "session-extend") {
			status = "APPROVED"
		}
	}
	if status == "PENDING_APPROVAL" {
		// A concurrent TUI decision may have completed between the read and
		// here; report the latest in-memory status.
		a.reqsMu.Lock()
		if current, ok := a.reqs[id]; ok {
			status = current.Status
		}
		a.reqsMu.Unlock()
	}
	if status != "PENDING_APPROVAL" && status != "APPROVED" {
		// KILLED/CANCELED/DENIED all stop the agent's wait. Only an explicit
		// DENY ends the session, but the polling client needs one terminal
		// state either way.
		status = "DENIED"
	}
	writeJSON(w, http.StatusOK, map[string]any{"request_id": rec.ID, "status": status})
}

func (a *API) pendingRenewalID(sessionID string) string {
	a.reqsMu.Lock()
	defer a.reqsMu.Unlock()
	return a.pendingRenewalIDLocked(sessionID)
}

func (a *API) pendingRenewalIDLocked(sessionID string) string {
	for _, rec := range a.reqs {
		if rec.SessionID == sessionID && rec.Status == "PENDING_APPROVAL" && requestOpType(rec) == "session.renew" {
			return rec.ID
		}
	}
	return ""
}

// approvePendingRenewal completes the session's pending renewal after an
// out-of-band extension (the phone session screen) so the CLI poll stops
// waiting and the stale TUI card disappears.
func (a *API) approvePendingRenewal(ctx context.Context, sessionID, source string) bool {
	return a.completePendingRenewal(ctx, sessionID, "ALLOW_ONCE", source)
}

func (a *API) denyPendingRenewal(ctx context.Context, sessionID, source string) bool {
	return a.completePendingRenewal(ctx, sessionID, "DENY", source)
}

// completePendingRenewal resolves the session's pending renewal after an
// out-of-band decision (phone session extend/revoke) so the CLI poll stops
// waiting and the TUI card disappears.
func (a *API) completePendingRenewal(ctx context.Context, sessionID, decision, source string) bool {
	a.renewMu.Lock()
	defer a.renewMu.Unlock()

	a.reqsMu.Lock()
	id := a.pendingRenewalIDLocked(sessionID)
	if id == "" {
		a.reqsMu.Unlock()
		return false
	}
	rec := a.reqs[id]
	now := time.Now().UTC()
	if a.st != nil {
		if err := a.st.CommitPendingDecision(ctx, store.Decision{
			RequestID: id, Decision: decision, DecisionSource: source, DecidedAt: now,
		}, nil); err != nil {
			a.reqsMu.Unlock()
			return false
		}
	}
	status := "APPROVED"
	if decision == "DENY" {
		status = "DENIED"
	}
	rec.Status = status
	rec.Decision = &decisionRecord{
		Decision:       decision,
		DecisionSource: source,
		DecidedAt:      now.Format(time.RFC3339Nano),
	}
	a.reqs[id] = rec
	a.reqsMu.Unlock()

	a.hub.Publish(events.Event{
		Type:      "request.decision",
		RequestID: id,
		SessionID: rec.SessionID,
		ClientID:  rec.ClientID,
		Data: map[string]any{
			"decision":        decision,
			"decision_source": source,
			"status":          status,
			"session_renew":   true,
		},
	})
	return true
}

// revokeSession is the single "end this session now" path used by the phone.
func (a *API) revokeSession(ctx context.Context, sessionID, source string) int {
	revoked := a.tokens.RevokeSession(sessionID)
	a.denyPendingRenewal(ctx, sessionID, source)
	a.markSessionEnded(ctx, sessionID)
	return revoked
}

func requestOpType(rec requestRecord) string {
	var op rules.Op
	if json.Unmarshal(rec.Op, &op) != nil {
		return ""
	}
	return op.Type
}

// markSessionEnded ends a session permanently: a future renewal asks for a new
// pairing code instead of resurrecting it. The store keeps the tombstone across
// restarts; the in-memory set covers store-less embedders.
func (a *API) markSessionEnded(ctx context.Context, sessionID string) {
	a.mu.Lock()
	if a.endedSessions == nil {
		a.endedSessions = map[string]bool{}
	}
	a.endedSessions[sessionID] = true
	if a.knownSessions == nil {
		a.knownSessions = map[string]bool{}
	}
	a.knownSessions[sessionID] = true
	a.mu.Unlock()
	if a.rules != nil {
		a.rules.DropSession(sessionID)
	}
	if a.st != nil {
		_ = a.st.EndSession(ctx, sessionID, time.Now().UTC())
	}
}

func (a *API) sessionEnded(ctx context.Context, sessionID string) bool {
	a.mu.Lock()
	ended := a.endedSessions[sessionID]
	known := a.knownSessions[sessionID]
	a.mu.Unlock()
	if ended {
		return true
	}
	if known {
		return false
	}
	if a.st == nil {
		return false
	}
	sess, err := a.st.GetSession(ctx, sessionID)
	if err != nil {
		// A missing row is a stable negative; a transient store error must
		// never poison the cache.
		if errors.Is(err, sql.ErrNoRows) {
			a.markSessionKnown(sessionID, false)
		}
		return false
	}
	if sess.EndedAt != nil {
		a.markSessionEnded(ctx, sessionID)
		return true
	}
	a.markSessionKnown(sessionID, false)
	return false
}

func (a *API) markSessionKnown(sessionID string, ended bool) {
	a.mu.Lock()
	if a.endedSessions == nil {
		a.endedSessions = map[string]bool{}
	}
	if a.knownSessions == nil {
		a.knownSessions = map[string]bool{}
	}
	a.knownSessions[sessionID] = true
	if ended {
		a.endedSessions[sessionID] = true
	}
	a.mu.Unlock()
}
