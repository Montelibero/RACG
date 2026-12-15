package tui

import "github.com/rivo/tview"

// actionButtonMinWidth is the width a button needs for its longest label
// ("Allow session", 13 characters) plus padding on both sides.
const actionButtonMinWidth = 16

// dashboardCenterColumns is the inner width of the "Request details" column:
// the dashboard body splits the screen 3 : 5 : 3 and the column has a border.
func dashboardCenterColumns(screenColumns int) int {
	return screenColumns*5/11 - 2
}

// actionRowsForWidth is how many rows the four action buttons need so that
// every label fits: one row on wide screens, a 2x2 grid on medium ones, one
// button per row when narrow.
func actionRowsForWidth(centerColumns int) int {
	switch {
	case centerColumns >= 4*actionButtonMinWidth:
		return 1
	case centerColumns >= 2*actionButtonMinWidth:
		return 2
	default:
		return 4
	}
}

// layoutPendingActions (re)builds the action button area at the bottom of the
// center column for the given number of rows; it is a no-op when nothing
// changed. The buttons themselves keep their identity, so focus, labels and
// handlers survive a rebuild.
func (s *uiState) layoutPendingActions(center *tview.Flex, rows int) {
	if center == nil {
		return
	}
	s.pendingCenter = center
	if s.pendingActionFlex != nil && s.pendingActionRows == rows {
		return
	}
	if s.pendingActionFlex != nil {
		center.RemoveItem(s.pendingActionFlex)
	}
	buttons := []*tview.Button{s.pendingOnceBtn, s.pendingSessBtn, s.pendingAlwaysBtn, s.pendingDenyBtn}
	var flex *tview.Flex
	if rows <= 1 {
		flex = actionButtonRow(buttons)
	} else {
		perRow := len(buttons) / rows
		flex = tview.NewFlex().SetDirection(tview.FlexRow)
		for start := 0; start < len(buttons); start += perRow {
			flex.AddItem(actionButtonRow(buttons[start:start+perRow]), 1, 0, false)
		}
	}
	s.pendingActionFlex = flex
	s.pendingActionRows = rows
	center.AddItem(flex, rows, 0, false)
}

func actionButtonRow(buttons []*tview.Button) *tview.Flex {
	row := tview.NewFlex().SetDirection(tview.FlexColumn)
	for _, b := range buttons {
		row.AddItem(b, 0, 1, false)
	}
	return row
}

// adaptPendingActions runs before every draw and re-lays out the action
// buttons when the terminal width crosses a threshold (including the very
// first draw, when the size becomes known).
func (s *uiState) adaptPendingActions(screenColumns int) {
	if screenColumns <= 0 {
		return
	}
	s.layoutPendingActions(s.pendingCenter, actionRowsForWidth(dashboardCenterColumns(screenColumns)))
}
