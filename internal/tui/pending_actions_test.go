package tui

import (
	"testing"

	"github.com/rivo/tview"
)

func TestActionRowsFollowTheCenterWidth(t *testing.T) {
	cases := []struct {
		screenColumns int
		centerColumns int
		rows          int
	}{
		{200, 88, 1}, // wide terminal: four buttons in one row
		{146, 64, 1},
		{145, 63, 2},
		{120, 52, 2}, // usual terminal: 2x2 grid
		{80, 34, 2},
		{75, 32, 2},
		{74, 31, 4},
		{60, 25, 4}, // the small terminal from the screenshot: one per row
	}
	for _, tc := range cases {
		if got := dashboardCenterColumns(tc.screenColumns); got != tc.centerColumns {
			t.Fatalf("center columns at %d = %d, want %d", tc.screenColumns, got, tc.centerColumns)
		}
		if got := actionRowsForWidth(tc.centerColumns); got != tc.rows {
			t.Fatalf("rows for center width %d = %d, want %d", tc.centerColumns, got, tc.rows)
		}
	}
	for _, tc := range []struct{ width, rows int }{{64, 1}, {63, 2}, {32, 2}, {31, 4}} {
		if got := actionRowsForWidth(tc.width); got != tc.rows {
			t.Fatalf("actionRowsForWidth(%d)=%d, want %d", tc.width, got, tc.rows)
		}
	}
}

func TestLayoutPendingActionsRebuildsOnlyOnChange(t *testing.T) {
	s := newUIState(nil, nil)
	s.pendingOnceBtn = tview.NewButton("Allow once")
	s.pendingSessBtn = tview.NewButton("Allow session")
	s.pendingAlwaysBtn = tview.NewButton("Allow always")
	s.pendingDenyBtn = tview.NewButton("Deny")
	center := tview.NewFlex().SetDirection(tview.FlexRow)
	center.AddItem(tview.NewBox(), 0, 1, false) // details

	s.layoutPendingActions(center, 2)
	if center.GetItemCount() != 2 || s.pendingActionRows != 2 {
		t.Fatalf("items=%d rows=%d", center.GetItemCount(), s.pendingActionRows)
	}
	grid, ok := center.GetItem(1).(*tview.Flex)
	if !ok || grid.GetItemCount() != 2 {
		t.Fatalf("2x2 layout is not a two-row grid: %+v", center.GetItem(1))
	}
	for row := 0; row < 2; row++ {
		line, ok := grid.GetItem(row).(*tview.Flex)
		if !ok || line.GetItemCount() != 2 {
			t.Fatalf("grid row %d: %+v", row, grid.GetItem(row))
		}
	}
	if got := grid.GetItem(0).(*tview.Flex).GetItem(0); got != tview.Primitive(s.pendingOnceBtn) {
		t.Fatalf("first button=%v", got)
	}

	// Same width bucket: nothing is rebuilt.
	before := s.pendingActionFlex
	s.layoutPendingActions(center, 2)
	if s.pendingActionFlex != before || center.GetItemCount() != 2 {
		t.Fatal("unchanged row count must keep the layout")
	}

	// Wide again: one row, same button objects, details still first.
	s.layoutPendingActions(center, 1)
	row, ok := center.GetItem(1).(*tview.Flex)
	if !ok || row.GetItemCount() != 4 || s.pendingActionRows != 1 {
		t.Fatalf("one-row layout: %+v", center.GetItem(1))
	}
	if _, isButton := row.GetItem(0).(*tview.Button); !isButton {
		t.Fatalf("one-row layout must hold the buttons directly: %+v", row.GetItem(0))
	}
	if row.GetItem(3) != tview.Primitive(s.pendingDenyBtn) || center.GetItemCount() != 2 {
		t.Fatalf("buttons after rebuild: %+v", row)
	}

	// Narrow: one button per row.
	s.layoutPendingActions(center, 4)
	stack, ok := center.GetItem(1).(*tview.Flex)
	if !ok || stack.GetItemCount() != 4 {
		t.Fatalf("stacked layout: %+v", center.GetItem(1))
	}
	if stack.GetItem(3).(*tview.Flex).GetItem(0) != tview.Primitive(s.pendingDenyBtn) {
		t.Fatal("Deny must stay the last button")
	}
}

func TestAdaptPendingActionsUsesTheScreenWidth(t *testing.T) {
	s := newUIState(nil, nil)
	s.pendingOnceBtn = tview.NewButton("Allow once")
	s.pendingSessBtn = tview.NewButton("Allow session")
	s.pendingAlwaysBtn = tview.NewButton("Allow always")
	s.pendingDenyBtn = tview.NewButton("Deny")
	center := tview.NewFlex().SetDirection(tview.FlexRow)
	center.AddItem(tview.NewBox(), 0, 1, false)

	s.adaptPendingActions(0) // no screen yet: nothing happens
	if center.GetItemCount() != 1 {
		t.Fatalf("items before the screen is known: %d", center.GetItemCount())
	}
	s.pendingCenter = center
	for cols, want := range map[int]int{160: 1, 100: 2, 55: 4, 120: 2} {
		s.adaptPendingActions(cols)
		if s.pendingActionRows != want || center.GetItemCount() != 2 {
			t.Fatalf("cols=%d rows=%d items=%d, want rows %d", cols, s.pendingActionRows, center.GetItemCount(), want)
		}
	}
}
