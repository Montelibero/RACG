package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/itolstov/racg/internal/rules"
)

type sqlExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

var ErrRequestNotPending = errors.New("REQUEST_NOT_PENDING")

// CommitPendingDecision atomically consumes a pending request, records its
// decision and installs any persistent rules. It does not grant authority:
// callers must authenticate and validate the decision before invoking it.
// A failed transaction leaves all three unchanged; a replay cannot overwrite
// a previous decision. Session rules are in-memory and are not passed here.
func (s *Store) CommitPendingDecision(ctx context.Context, d Decision, persistentRules []rules.Rule) error {
	status := "APPROVED"
	switch d.Decision {
	case "DENY":
		status = "DENIED"
	case "ALLOW_ONCE", "ALLOW_SESSION", "ALLOW_ALWAYS", "ALLOW_RULE":
	default:
		return fmt.Errorf("unsupported decision %q", d.Decision)
	}
	if d.Decision != "ALLOW_ALWAYS" && len(persistentRules) != 0 {
		return errors.New("persistent rules require ALLOW_ALWAYS")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE requests SET status = ? WHERE request_id = ? AND status = 'PENDING_APPROVAL'", status, d.RequestID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrRequestNotPending
	}
	if err := insertDecision(ctx, tx, d); err != nil {
		return err
	}
	for _, rule := range persistentRules {
		if err := insertAlwaysRule(ctx, tx, rule, d.DecidedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// OverrideDecision replaces the persisted decision after a post-commit
// failure, for example a renewal whose token turned out to be non-extendable.
// Unlike CommitPendingDecision it accepts any current request status, because
// the caller is correcting a decision it already saved.
func (s *Store) OverrideDecision(ctx context.Context, requestID, status string, d Decision) error {
	if requestID == "" || status == "" || d.Decision == "" || d.DecisionSource == "" {
		return errors.New("request, status, decision and source are required")
	}
	if d.RequestID != "" && d.RequestID != requestID {
		return errors.New("decision request id mismatch")
	}
	d.RequestID = requestID
	if d.DecidedAt.IsZero() {
		d.DecidedAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE requests SET status = ? WHERE request_id = ?", status, requestID); err != nil {
		return err
	}
	var ruleID sql.NullString
	if d.RuleID != "" {
		ruleID = sql.NullString{String: d.RuleID, Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO decisions(request_id, decision, decision_source, decided_at, rule_id)
VALUES(?, ?, ?, ?, ?)
ON CONFLICT(request_id) DO UPDATE SET
  decision = excluded.decision,
  decision_source = excluded.decision_source,
  decided_at = excluded.decided_at,
  rule_id = excluded.rule_id`,
		d.RequestID, d.Decision, d.DecisionSource, d.DecidedAt.UTC().Format(time.RFC3339Nano), ruleID); err != nil {
		return err
	}
	return tx.Commit()
}
