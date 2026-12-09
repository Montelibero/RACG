package tui

import (
	"strings"
	"testing"
)

func TestPairingCopyText(t *testing.T) {
	cfg := ServeUIConfig{
		Version:  "0.3.4",
		Profile:  "docker",
		Hostname: "server1",
		Listen:   "100.82.1.2:8777",
		DBPath:   "/root/.config/racg/docker.db",
	}
	code := "GQ6BN2"
	got := PairingCopyText(cfg, code)

	// The copied text must carry the same identification the console shows.
	if head := serverInfoText(cfg); !strings.HasPrefix(got, head) {
		t.Fatalf("copy text does not start with the console server info:\n%s", got)
	}
	for _, want := range []string{
		"RACG serve v0.3.4",
		"identity: docker @ server1:8777",
		"hostname: server1",
		"profile: docker",
		"listening: http://100.82.1.2:8777",
		"db: /root/.config/racg/docker.db",
		"tls: unavailable",
		"pairing_code=" + code,
		"racg login --host server1:8777 --pairing-code " + code,
	} {
		if !containsLine(got, want) {
			t.Fatalf("missing line %q in:\n%s", want, got)
		}
	}
	// The code appears once as a field and once inside the login command,
	// never under several aliases.
	if n := strings.Count(got, code); n != 2 {
		t.Fatalf("pairing code appears %d times, want 2:\n%s", n, got)
	}
	for _, unwanted := range []string{"RACG_CODE=", "open_session"} {
		if strings.Contains(got, unwanted) {
			t.Fatalf("copy text still contains %q:\n%s", unwanted, got)
		}
	}
}

func TestPairingCopyTextWithoutProfileOrHostname(t *testing.T) {
	got := PairingCopyText(ServeUIConfig{Version: "0.3.4", Listen: "127.0.0.1:8777"}, "ABC123")
	for _, want := range []string{
		"identity: 127.0.0.1:8777",
		"hostname: ",
		"profile: (default)",
		"listening: http://127.0.0.1:8777",
		"pairing_code=ABC123",
		"racg login --host 127.0.0.1:8777 --pairing-code ABC123",
	} {
		if !containsLine(got, want) {
			t.Fatalf("missing line %q in:\n%s", want, got)
		}
	}
}

func containsLine(s, line string) bool {
	// Cheap exact-line matcher to keep output copy-friendly.
	start := 0
	for start <= len(s) {
		end := start
		for end < len(s) && s[end] != '\n' {
			end++
		}
		if s[start:end] == line {
			return true
		}
		if end == len(s) {
			break
		}
		start = end + 1
	}
	return false
}
