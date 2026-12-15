package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/itolstov/racg/internal/application"
	"github.com/itolstov/racg/internal/events"
	"github.com/itolstov/racg/internal/store"
	"github.com/rivo/tview"
)

// fakeBackend is an empty InteractiveBackend so the dashboard can be drawn.
type fakeBackend struct{}

func (fakeBackend) PairingCode() string                               { return "ABC123" }
func (fakeBackend) PairingExpiresIn() time.Duration                   { return time.Minute }
func (fakeBackend) RegeneratePairingCode()                            {}
func (fakeBackend) SubscribeEvents(int) (<-chan events.Event, func()) { return nil, func() {} }
func (fakeBackend) GetLiveJobOutput(string) (string, bool)            { return "", false }
func (fakeBackend) ListPendingForTUI() []application.RequestSummary   { return nil }
func (fakeBackend) ListRunningForTUI() []application.RequestSummary   { return nil }
func (fakeBackend) ListJobsForTUI(bool) []application.RequestSummary  { return nil }
func (fakeBackend) GetRequestInfoForTUI(string) (application.RequestInfo, bool) {
	return application.RequestInfo{}, false
}
func (fakeBackend) DecideForTUI(string, string) error { return nil }
func (fakeBackend) DecideWithRulePatternsForTUI(string, string, []string) error {
	return nil
}
func (fakeBackend) RuleScopeAnalysisForTUI(string) ([]application.RuleScopeCandidate, string) {
	return nil, ""
}
func (fakeBackend) KillForTUI(string) error                 { return nil }
func (fakeBackend) ListSessionRulesForTUI() []store.RuleRow { return nil }
func (fakeBackend) AddManualRuleForTUI(application.ManualRuleInput) (string, error) {
	return "", nil
}
func (fakeBackend) ListManualRuleSessionsForTUI() ([]application.RuleSession, error) {
	return nil, nil
}
func (fakeBackend) SetAlwaysRuleEnabledForTUI(string, bool) error { return nil }
func (fakeBackend) DeleteRuleForTUI(string, string) error         { return nil }

type fakeHistory struct{}

func (fakeHistory) ListRules(context.Context, int) ([]store.RuleRow, error) { return nil, nil }
func (fakeHistory) ListSessions(context.Context, int) ([]store.Session, error) {
	return nil, nil
}
func (fakeHistory) ListSessionHistoryItems(context.Context, string, int) ([]store.SessionHistoryItem, error) {
	return nil, nil
}

var _ application.InteractiveBackend = fakeBackend{}
var _ application.HistoryReader = fakeHistory{}

// TestPendingButtonsRenderUnclipped draws the real dashboard on simulation
// screens of different widths: every action label must appear in full, on one
// row when wide and stacked when narrow.
func TestPendingButtonsRenderUnclipped(t *testing.T) {
	for _, tc := range []struct {
		cols     int
		wantRows int
	}{
		{60, 4}, // the small terminal from the screenshot
		{80, 2},
		{120, 2},
		{160, 1},
	} {
		app := tview.NewApplication()
		pages := tview.NewPages()
		s := newUIState(fakeBackend{}, fakeHistory{})
		cfg := ServeUIConfig{
			Version: "test", Listen: "127.0.0.1:8777", Hostname: "server1", DBPath: "/tmp/racg.db",
			API: fakeBackend{}, Store: fakeHistory{},
			TLS: func() TLSPortStatus { return TLSPortStatus{} },
		}
		dashboard := buildDashboardPage(app, pages, s, cfg)

		// Draw the page the way the application does before each frame: the
		// before-draw hook adapts the buttons to the terminal width, then the
		// root primitive paints the screen.
		screen := tcell.NewSimulationScreen("UTF-8")
		if err := screen.Init(); err != nil {
			t.Fatalf("screen init: %v", err)
		}
		screen.SetSize(tc.cols, 24)
		screen.Clear()
		dashboard.SetRect(0, 0, tc.cols, 24)
		s.adaptPendingActions(tc.cols)
		dashboard.Draw(screen)
		screen.Show() // the simulation screen applies SetContent on Show

		lines := screenLines(screen)
		rowsWithLabel := map[string]int{}
		for i, line := range lines {
			for _, label := range []string{"Allow once", "Allow session", "Allow always", "Deny"} {
				if strings.Contains(line, label) {
					if prev, ok := rowsWithLabel[label]; ok && prev != i {
						t.Fatalf("cols=%d: %q found twice (%d, %d):\n%s", tc.cols, label, prev, i, strings.Join(lines, "\n"))
					}
					rowsWithLabel[label] = i
				}
			}
		}
		if len(rowsWithLabel) != 4 {
			t.Fatalf("cols=%d: labels found %v (rows), want all four unclipped:\n%s", tc.cols, rowsWithLabel, strings.Join(lines, "\n"))
		}
		distinct := map[int]bool{}
		for _, row := range rowsWithLabel {
			distinct[row] = true
		}
		if len(distinct) != tc.wantRows {
			t.Fatalf("cols=%d: labels on %d rows (%v), want %d", tc.cols, len(distinct), rowsWithLabel, tc.wantRows)
		}
		screen.Fini()
	}
}

func screenLines(screen tcell.SimulationScreen) []string {
	cells, width, height := screen.GetContents()
	var lines []string
	for y := 0; y < height; y++ {
		var b strings.Builder
		for x := 0; x < width; x++ {
			cell := cells[y*width+x]
			if len(cell.Runes) > 0 {
				b.WriteRune(cell.Runes[0])
			} else {
				b.WriteByte(' ')
			}
		}
		lines = append(lines, strings.TrimRight(b.String(), " "))
	}
	return lines
}
