package tui

import (
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func TestRefreshPendingActionsUsesExtendForRenewal(t *testing.T) {
	s := newUIState(nil, nil)
	s.pendingOnceBtn = tview.NewButton("Allow once")
	s.pendingSessBtn = tview.NewButton("Allow session")
	s.pendingAlwaysBtn = tview.NewButton("Allow always")
	s.pendingHint = tview.NewTextView()

	s.selectedPendingRenew = true
	s.refreshPendingActions()
	if got := s.pendingOnceBtn.GetLabel(); got != "Extend" {
		t.Fatalf("renewal primary action=%q", got)
	}
	if got := s.pendingHint.GetText(true); got != "Session expired. Actions: a extend | d deny | mouse" {
		t.Fatalf("renewal hint=%q", got)
	}

	s.selectedPendingRenew = false
	s.refreshPendingActions()
	if got := s.pendingOnceBtn.GetLabel(); got != "Allow once" {
		t.Fatalf("normal primary action=%q", got)
	}
}

func TestRenewalHotkeysExtendAndDeny(t *testing.T) {
	for _, tc := range []struct {
		key  rune
		want string
	}{
		{'a', "ALLOW_ONCE"},
		{'d', "DENY"},
	} {
		s := newUIState(nil, nil)
		got := make(chan string, 1)
		s.decisionRunner = func(_ string, decision string) error {
			got <- decision
			return nil
		}
		s.selectedPending = "req-renew"
		s.selectedPendingRenew = true

		if !s.handlePendingActionHotkey(nil, nil, tcell.NewEventKey(tcell.KeyRune, tc.key, tcell.ModNone)) {
			t.Fatalf("key %q was not handled", string(tc.key))
		}
		select {
		case decision := <-got:
			if decision != tc.want {
				t.Fatalf("key %q decision=%q want %q", string(tc.key), decision, tc.want)
			}
		case <-time.After(time.Second):
			t.Fatalf("key %q did not trigger a decision", string(tc.key))
		}
	}

	// Reusable-rule keys are ignored for a renewal.
	s := newUIState(nil, nil)
	called := make(chan string, 1)
	s.decisionRunner = func(_ string, decision string) error {
		called <- decision
		return nil
	}
	s.selectedPending = "req-renew"
	s.selectedPendingRenew = true
	if s.handlePendingActionHotkey(nil, nil, tcell.NewEventKey(tcell.KeyRune, 's', tcell.ModNone)) {
		t.Fatalf("'s' must be ignored for a renewal")
	}
	select {
	case decision := <-called:
		t.Fatalf("'s' triggered %q", decision)
	case <-time.After(20 * time.Millisecond):
	}
}
