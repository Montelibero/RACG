package tui

import (
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/itolstov/racg/internal/config"
	"github.com/itolstov/racg/internal/httpapi"
)

func collectButtonLabels(p tview.Primitive, out *[]string) {
	switch v := p.(type) {
	case *tview.Button:
		*out = append(*out, v.GetLabel())
	case *tview.Flex:
		for i := 0; i < v.GetItemCount(); i++ {
			collectButtonLabels(v.GetItem(i), out)
		}
	}
}

func TestShowHistoryCallsRefresh(t *testing.T) {
	s := newUIState(nil, nil)
	called := 0
	s.historyRefresh = func() { called++ }

	s.showHistory(nil, nil)
	if s.page != "history" {
		t.Fatalf("page=%q, want history", s.page)
	}
	if called != 1 {
		t.Fatalf("refresh called %d times, want 1", called)
	}
}

func TestShowRulesCallsRefresh(t *testing.T) {
	s := newUIState(nil, nil)
	called := 0
	s.rulesRefresh = func() { called++ }

	s.showRules(nil, nil)
	if s.page != "rules" {
		t.Fatalf("page=%q, want rules", s.page)
	}
	if called != 1 {
		t.Fatalf("refresh called %d times, want 1", called)
	}
}

func TestRulesPageOffersManualSessionAndAlwaysButtons(t *testing.T) {
	app := tview.NewApplication()
	pages := tview.NewPages()
	s := newUIState(httpapi.New(config.Defaults()), nil)
	root := buildRulesPage(app, pages, s, ServeUIConfig{API: s.api})
	var labels []string
	collectButtonLabels(root, &labels)
	joined := strings.Join(labels, "|")
	for _, want := range []string{"Add Session", "Add Always"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("buttons=%q missing %q", joined, want)
		}
	}
}

func TestRuleScopeOverlayWithoutCandidatesDoesNotOfferSave(t *testing.T) {
	app := tview.NewApplication()
	pages := tview.NewPages()
	s := newUIState(httpapi.New(config.Defaults()), nil)
	s.selectedPending = "missing-request"
	s.openRuleScopeOverlay(app, pages, "ALLOW_SESSION")

	name, primitive := pages.GetFrontPage()
	if name != "rule_scope" {
		t.Fatalf("front=%q, want rule_scope", name)
	}
	var labels []string
	collectButtonLabels(primitive, &labels)
	joined := strings.Join(labels, "|")
	if strings.Contains(joined, "Save") {
		t.Fatalf("buttons=%q unexpectedly offer Save", joined)
	}
	if !strings.Contains(joined, "Close") {
		t.Fatalf("buttons=%q missing Close", joined)
	}
}

func TestPathRuleScopeHelpExplainsWildcard(t *testing.T) {
	for _, opType := range []string{"fs.upload", "fs.download"} {
		got := ruleScopeHelpText([]httpapi.RuleScopeCandidate{{OpType: opType}})
		if !strings.Contains(got, "* creates a glob") {
			t.Fatalf("op=%s help=%q", opType, got)
		}
		if !strings.Contains(got, "leading = keeps it literal") {
			t.Fatalf("op=%s help=%q", opType, got)
		}
	}
}

func TestRulesPageManualRuleHotkeysWorkOnEnglishAndRussianLayouts(t *testing.T) {
	for _, key := range []rune{'a', 'ф', 's', 'ы'} {
		t.Run(string(key), func(t *testing.T) {
			app := tview.NewApplication()
			pages := tview.NewPages()
			s := newUIState(httpapi.New(config.Defaults()), nil)
			root := buildRulesPage(app, pages, s, ServeUIConfig{API: s.api})
			pages.AddPage("rules", root, true, true)
			handler := root.InputHandler()
			if handler == nil {
				t.Fatal("rules page has no input handler")
			}
			handler(tcell.NewEventKey(tcell.KeyRune, key, tcell.ModNone), func(p tview.Primitive) {
				app.SetFocus(p)
			})
			front, _ := pages.GetFrontPage()
			if front != "manual_rule" {
				t.Fatalf("key=%q front=%q, want manual_rule", key, front)
			}
		})
	}
}

func TestMaybeAutoSwitchToDashboardFromPairing(t *testing.T) {
	s := newUIState(nil, nil)
	s.page = "pairing"

	if switched := s.maybeAutoSwitchToDashboard(nil, nil, 1); !switched {
		t.Fatalf("expected switch=true")
	}
	if s.page != "dashboard" {
		t.Fatalf("page=%q, want dashboard", s.page)
	}
}

func TestManualServerPageDoesNotAutoSwitchToDashboard(t *testing.T) {
	s := newUIState(nil, nil)
	pages := tview.NewPages()
	pages.AddPage("pairing", tview.NewBox(), true, false)
	pages.AddPage("dashboard", tview.NewBox(), true, true)

	s.showServer(nil, pages)
	if switched := s.maybeAutoSwitchToDashboard(nil, pages, 1); switched {
		t.Fatal("manual server page auto-switched to dashboard")
	}
	if s.page != "pairing" || s.activeMainTab != "server" {
		t.Fatalf("page=%q active=%q, want pairing/server", s.page, s.activeMainTab)
	}
}

func TestGlobalZeroOpensServerPage(t *testing.T) {
	app := tview.NewApplication()
	pages := tview.NewPages()
	pages.AddPage("pairing", tview.NewBox(), true, false)
	pages.AddPage("dashboard", tview.NewBox(), true, true)
	s := newUIState(nil, nil)
	s.page = "dashboard"

	ev := tcell.NewEventKey(tcell.KeyRune, '0', tcell.ModNone)
	if got := s.handleGlobalInput(app, pages, ServeUIConfig{}, ev); got != nil {
		t.Fatalf("0 key was not consumed: %#v", got)
	}
	name, _ := pages.GetFrontPage()
	if name != "pairing" || s.activeMainTab != "server" {
		t.Fatalf("front=%q active=%q, want pairing/server", name, s.activeMainTab)
	}
}

func TestSwitchMainPageHidesPrevious(t *testing.T) {
	s := newUIState(nil, nil)
	pages := tview.NewPages()
	pages.AddPage("pairing", tview.NewBox(), true, true)
	pages.AddPage("dashboard", tview.NewBox(), true, false)
	pages.AddPage("rules", tview.NewBox(), true, false)
	pages.AddPage("history", tview.NewBox(), true, false)

	s.switchMainPage(pages, "history")
	name, _ := pages.GetFrontPage()
	if name != "history" {
		t.Fatalf("front=%q, want history", name)
	}

	s.switchMainPage(pages, "dashboard")
	name, _ = pages.GetFrontPage()
	if name != "dashboard" {
		t.Fatalf("front=%q, want dashboard", name)
	}
}

func TestBackDoesNotLeaveDashboard(t *testing.T) {
	s := newUIState(nil, nil)
	s.page = "dashboard"
	pages := tview.NewPages()
	pages.AddPage("pairing", tview.NewBox(), true, false)
	pages.AddPage("dashboard", tview.NewBox(), true, true)

	s.back(nil, pages)

	if s.page != "dashboard" {
		t.Fatalf("page=%q, want dashboard", s.page)
	}
	name, _ := pages.GetFrontPage()
	if name != "dashboard" {
		t.Fatalf("front=%q, want dashboard", name)
	}
}

func TestRenderMainTabsMarksActivePage(t *testing.T) {
	s := newUIState(nil, nil)
	s.page = "dashboard"
	s.setActiveMainTab("pending")
	got := s.renderMainTabs()

	for _, want := range []string{"0 Server", "[1 Pending]", "2 Jobs", "3 Rules", "4 History"} {
		if !strings.Contains(got, want) {
			t.Fatalf("tabs=%q want %q", got, want)
		}
	}

	s.setActiveMainTab("jobs")
	got = s.renderMainTabs()
	for _, want := range []string{"0 Server", "1 Pending", "[2 Jobs]", "3 Rules", "4 History"} {
		if !strings.Contains(got, want) {
			t.Fatalf("tabs=%q want %q", got, want)
		}
	}
	if strings.Contains(got, "[1 Pending]") {
		t.Fatalf("tabs=%q still marks pending active", got)
	}

	s.page = "rules"
	s.setActiveMainTab("rules")
	got = s.renderMainTabs()
	if !strings.Contains(got, "[3 Rules]") {
		t.Fatalf("tabs=%q", got)
	}

	s.page = "pairing"
	s.setActiveMainTab("server")
	got = s.renderMainTabs()
	if !strings.Contains(got, "[0 Server]") {
		t.Fatalf("tabs=%q", got)
	}
}

func TestMainTabAtUsesRenderedTabPositions(t *testing.T) {
	tests := []struct {
		name string
		text string
		x    int
		want string
	}{
		{
			name: "server",
			text: "[0 Server]   1 Pending   2 Jobs   3 Rules   4 History",
			x:    0,
			want: "server",
		},
		{
			name: "active first tab bracket",
			text: "0 Server   [1 Pending]   2 Jobs   3 Rules   4 History",
			x:    strings.Index("0 Server   [1 Pending]   2 Jobs   3 Rules   4 History", "[1 Pending]"),
			want: "pending",
		},
		{
			name: "inactive jobs after active pending",
			text: "[1 Pending]   2 Jobs   3 Rules   4 History",
			x:    strings.Index("[1 Pending]   2 Jobs   3 Rules   4 History", "2 Jobs"),
			want: "jobs",
		},
		{
			name: "active jobs starts earlier",
			text: "1 Pending   [2 Jobs]   3 Rules   4 History",
			x:    strings.Index("1 Pending   [2 Jobs]   3 Rules   4 History", "[2 Jobs]"),
			want: "jobs",
		},
		{
			name: "history",
			text: "1 Pending   2 Jobs   3 Rules   [4 History]",
			x:    strings.Index("1 Pending   2 Jobs   3 Rules   [4 History]", "4 History"),
			want: "history",
		},
		{
			name: "gap",
			text: "[1 Pending]   2 Jobs   3 Rules   4 History",
			x:    strings.Index("[1 Pending]   2 Jobs   3 Rules   4 History", "   "),
			want: "",
		},
		{
			name: "jobs after update marker",
			text: "[0 Server ↑]   1 Pending   2 Jobs   3 Rules   4 History",
			x:    tview.TaggedStringWidth("[0 Server ↑]   1 Pending   "),
			want: "jobs",
		},
	}
	for _, tt := range tests {
		if got := mainTabAt(tt.x, tt.text); got != tt.want {
			t.Fatalf("%s: mainTabAt=%q want %q", tt.name, got, tt.want)
		}
	}
}

func TestStatusBarDoesNotShowRootMode(t *testing.T) {
	s := newUIState(nil, nil)
	status := tview.NewTextView()

	s.refreshStatusBar(status)
	if got := status.GetText(false); got != "" {
		t.Fatalf("status without api=%q, want empty", got)
	}

	s.api = httpapi.New(config.Defaults())
	s.refreshStatusBar(status)
	got := status.GetText(false)
	if strings.Contains(got, "ROOT MODE") {
		t.Fatalf("status=%q still contains ROOT MODE", got)
	}
	for _, want := range []string{"F1 help", "pending=0", "running=0"} {
		if !strings.Contains(got, want) {
			t.Fatalf("status=%q want %q", got, want)
		}
	}
}

func TestTerminalTitleDistinguishesApprovalFromRunning(t *testing.T) {
	tests := []struct {
		name             string
		pending, running int
		want             string
	}{
		{name: "idle", want: "RACG v0.2.5 · docker @ server1:8777"},
		{name: "approval", pending: 2, want: "[APPROVAL 2] RACG v0.2.5 · docker @ server1:8777"},
		{name: "running", running: 3, want: "[RUN 3] RACG v0.2.5 · docker @ server1:8777"},
		{name: "approval wins", pending: 2, running: 3, want: "[APPROVAL 2] RACG v0.2.5 · docker @ server1:8777 · running=3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := terminalTitle("0.2.5", "docker @ server1:8777", tt.pending, tt.running, 0)
			if got != tt.want {
				t.Fatalf("title=%q, want %q", got, tt.want)
			}
		})
	}
}

func TestServerIdentityUsesProfileHostnameAndListenPort(t *testing.T) {
	tests := []struct {
		profile  string
		hostname string
		listen   string
		want     string
	}{
		{profile: "docker", hostname: "server1", listen: "100.82.1.2:8777", want: "docker @ server1:8777"},
		{hostname: "server1", listen: "100.82.1.2:8777", want: "server1:8777"},
		{listen: "100.82.1.2:8777", want: "100.82.1.2:8777"},
	}
	for _, tt := range tests {
		if got := serverIdentity(tt.profile, tt.hostname, tt.listen); got != tt.want {
			t.Fatalf("serverIdentity(%q, %q, %q)=%q, want %q", tt.profile, tt.hostname, tt.listen, got, tt.want)
		}
	}
}

func TestServerInfoTextShowsIdentityAndPaths(t *testing.T) {
	got := serverInfoText(ServeUIConfig{
		Version:  "0.3.4",
		Profile:  "docker",
		Hostname: "server1",
		Listen:   "100.82.1.2:8777",
		DBPath:   "/root/.config/racg/docker.db",
		TLS:      func() TLSPortStatus { return TLSPortStatus{} },
	})
	for _, want := range []string{
		"RACG serve v0.3.4",
		"identity: docker @ server1:8777",
		"hostname: server1",
		"profile: docker",
		"listening: http://100.82.1.2:8777",
		"db: /root/.config/racg/docker.db",
		"tls: off\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("server info missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "cert_sha256") {
		t.Fatalf("closed TLS port must not print a fingerprint:\n%s", got)
	}
}

func TestServerInfoTextShowsOnDemandHTTPS(t *testing.T) {
	cfg := ServeUIConfig{
		Version:  "0.6.5",
		Profile:  "docker",
		Hostname: "server1",
		Listen:   "100.82.1.2:8777",
		TLS: func() TLSPortStatus {
			return TLSPortStatus{Enabled: true, Port: 8778, CertSHA256: "ab12"}
		},
	}
	got := serverInfoText(cfg)
	for _, want := range []string{"tls: https://server1:8778\n", "cert_sha256: ab12\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("server info missing %q:\n%s", want, got)
		}
	}
	// The Copy overlay carries the same lines to the agent.
	if copy := PairingCopyText(cfg, "GQ6BN2"); !strings.Contains(copy, "tls: https://server1:8778\ncert_sha256: ab12\n") {
		t.Fatalf("copy text missing tls lines:\n%s", copy)
	}
	// Without a TLS port on the server (headless) the line says so.
	if got := tlsText(ServeUIConfig{}); got != "tls: unavailable\n" {
		t.Fatalf("tlsText without TLS func=%q", got)
	}
}

func TestBackFromSecondaryPagesReturnsDashboard(t *testing.T) {
	for _, page := range []string{"rules", "history", "job"} {
		s := newUIState(nil, nil)
		s.page = page
		pages := tview.NewPages()
		pages.AddPage("dashboard", tview.NewBox(), true, false)
		pages.AddPage("rules", tview.NewBox(), true, page == "rules")
		pages.AddPage("history", tview.NewBox(), true, page == "history")
		pages.AddPage("job", tview.NewBox(), true, page == "job")

		s.back(nil, pages)

		if s.page != "dashboard" {
			t.Fatalf("from %q page=%q, want dashboard", page, s.page)
		}
		name, _ := pages.GetFrontPage()
		if name != "dashboard" {
			t.Fatalf("from %q front=%q, want dashboard", page, name)
		}
	}
}

func TestBackFromJobClosesHelpOverlay(t *testing.T) {
	s := newUIState(nil, nil)
	s.page = "job"
	pages := tview.NewPages()
	pages.AddPage("dashboard", tview.NewBox(), true, false)
	pages.AddPage("job", tview.NewBox(), true, true)
	pages.AddPage("help", tview.NewBox(), true, true)
	s.overlayClose = func() {
		pages.HidePage("help")
		s.overlayClose = nil
	}

	s.back(nil, pages)

	if s.overlayClose != nil {
		t.Fatal("overlayClose still set")
	}
	if s.page != "dashboard" {
		t.Fatalf("page=%q, want dashboard", s.page)
	}
	name, _ := pages.GetFrontPage()
	if name != "dashboard" {
		t.Fatalf("front=%q, want dashboard", name)
	}
}

func TestLeaveJobPageDoesNotRevealHiddenHelp(t *testing.T) {
	s := newUIState(nil, nil)
	s.page = "job"
	pages := tview.NewPages()
	pages.AddPage("dashboard", tview.NewBox(), true, false)
	pages.AddPage("help", tview.NewBox(), true, false)
	pages.AddAndSwitchToPage("job", tview.NewBox(), true)

	s.leaveJobPage(nil, pages, nil)

	if pageVisible(pages, "help") {
		t.Fatal("hidden help overlay became visible after leaving job")
	}
	name, _ := pages.GetFrontPage()
	if name != "dashboard" {
		t.Fatalf("front=%q, want dashboard", name)
	}
}

func TestBackFromJobFocusesJobsList(t *testing.T) {
	app := tview.NewApplication()
	s := newUIState(httpapi.New(config.Defaults()), nil)
	s.page = "job"
	s.filter = tview.NewInputField()
	s.details = tview.NewTextView()
	s.pendingList = tview.NewList()
	s.jobsList = tview.NewList()
	pages := tview.NewPages()
	pages.AddPage("dashboard", tview.NewBox(), true, false)
	pages.AddAndSwitchToPage("job", tview.NewBox(), true)

	s.back(app, pages)

	if got := app.GetFocus(); got != s.jobsList {
		t.Fatalf("focus=%T, want jobsList", got)
	}
}

func TestGlobalTabDoesNotLeaveOverlay(t *testing.T) {
	app := tview.NewApplication()
	pages := tview.NewPages()
	s := newUIState(nil, nil)
	mainA := tview.NewInputField()
	mainB := tview.NewList()
	overlayInput := tview.NewInputField()
	s.focus = []tview.Primitive{mainA, mainB}
	app.SetFocus(overlayInput)
	s.overlayClose = func() {}

	ev := tcell.NewEventKey(tcell.KeyTAB, 0, tcell.ModNone)
	if got := s.handleGlobalInput(app, pages, ServeUIConfig{}, ev); got != ev {
		t.Fatalf("Tab should be passed to overlay, got %#v", got)
	}
	if got := app.GetFocus(); got != overlayInput {
		t.Fatalf("focus=%T, want overlay input", got)
	}
}

func TestGlobalTabIsPassedToConfirmationModal(t *testing.T) {
	app := tview.NewApplication()
	pages := tview.NewPages()
	s := newUIState(nil, nil)
	background := tview.NewButton("background")
	modal := tview.NewModal().SetText("Update?").AddButtons([]string{"Cancel", "Update"})
	s.serverFocus = []tview.Primitive{background}
	s.setCurrentPage("pairing")
	pages.AddPage("pairing", background, true, true)
	pages.AddPage("confirm_update", modal, true, true)
	app.SetFocus(modal)
	before := app.GetFocus()

	ev := tcell.NewEventKey(tcell.KeyTAB, 0, tcell.ModNone)
	if got := s.handleGlobalInput(app, pages, ServeUIConfig{}, ev); got != ev {
		t.Fatalf("Tab should be passed to confirmation modal, got %#v", got)
	}
	if got := app.GetFocus(); got != before {
		t.Fatalf("focus changed from %T to %T", before, got)
	}
}

func TestPendingActionHotkeysWorkAcrossDashboardFocus(t *testing.T) {
	tests := []rune{'a', 'ф', 's', 'ы', 'A', 'Ф', 'd', 'в'}
	for _, key := range tests {
		t.Run(string(key), func(t *testing.T) {
			app := tview.NewApplication()
			s := newUIState(nil, nil)
			s.page = "dashboard"
			s.details = tview.NewTextView()
			app.SetFocus(s.details)

			ev := tcell.NewEventKey(tcell.KeyRune, key, tcell.ModNone)
			if got := s.handleGlobalInput(app, tview.NewPages(), ServeUIConfig{}, ev); got != nil {
				t.Fatalf("hotkey %q was not consumed outside pending list", string(key))
			}
		})
	}
}

func TestPendingActionHotkeysRemainAvailableInFilter(t *testing.T) {
	app := tview.NewApplication()
	s := newUIState(nil, nil)
	s.page = "dashboard"
	s.filter = tview.NewInputField()
	app.SetFocus(s.filter)

	ev := tcell.NewEventKey(tcell.KeyRune, 'a', tcell.ModNone)
	if got := s.handleGlobalInput(app, tview.NewPages(), ServeUIConfig{}, ev); got != ev {
		t.Fatalf("filter input hotkey was consumed: %#v", got)
	}
}

func TestOpenHelpSendsOverlayToFront(t *testing.T) {
	s := newUIState(nil, nil)
	pages := tview.NewPages()
	pages.AddPage("help", tview.NewBox(), true, false)
	pages.AddPage("dashboard", tview.NewBox(), true, true)
	pages.AddPage("job", tview.NewBox(), true, true)

	s.openHelp(nil, pages)

	name, _ := pages.GetFrontPage()
	if name != "help" {
		t.Fatalf("front=%q, want help", name)
	}

	s.closeOverlay(pages)
	name, _ = pages.GetFrontPage()
	if name == "help" {
		t.Fatalf("front=%q after close, want non-help page", name)
	}
}

func TestHelpTextUsesF1Only(t *testing.T) {
	got := helpText()
	if !strings.Contains(got, "F1 help") {
		t.Fatalf("helpText=%q, want F1 help hint", got)
	}
	if !strings.Contains(got, "0 server") {
		t.Fatalf("helpText=%q, want 0 server hint", got)
	}
	for _, removed := range []string{"? help", "r rules", "h history"} {
		if strings.Contains(got, removed) {
			t.Fatalf("helpText=%q still contains removed shortcut %q", got, removed)
		}
	}
	if !strings.Contains(got, "rules: a add always / s add session") {
		t.Fatalf("help missing manual rule hotkeys: %q", got)
	}
}
