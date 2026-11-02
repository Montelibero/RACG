package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRootUsageIncludesQuickStartServeCommand(t *testing.T) {
	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)

	if code := root.Run(nil); code != 2 {
		t.Fatalf("code=%d stderr=%q", code, errOut.String())
	}

	want := "sudo racg serve -listen-addr 127.0.0.1 -port 8777"
	if !strings.Contains(errOut.String(), want) {
		t.Fatalf("stderr=%q, want contains %q", errOut.String(), want)
	}
}

func TestRootHelpIncludesFileAndConfigExamples(t *testing.T) {
	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)

	if code := root.Run([]string{"--help"}); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errOut.String())
	}

	got := out.String()
	for _, want := range []string{
		"racg file read /path/file.txt",
		"racg file patch /path/file.txt --diff-file /tmp/change.patch",
		"racg file upload ./local.bin /srv/remote.bin",
		"racg file download /srv/remote.bin ./local.bin",
		"racg config set values.yaml image.tag v1.2.3 --format yaml",
		"racg run -- bash -lc",
		"racg request wait <id>",
		"--execution-timeout 2m",
		"--status-interval 30s",
		"--reconnect-timeout 5m",
		"racg run --script ./maintenance.sh",
		"racg run --stdin-file ./query.sql",
		"racg run --script-stdin",
		"racg update --check",
		"Server ↑ means an update is available",
		"Server ↻ means the binary was updated",
		"Version mismatch warnings are recommendations and never block login",
		"expired idle session asks the TUI/phone to extend it",
		"same session id keeps ALLOW_SESSION",
		"Deny is final: pair a new client",
		"racg session status reports EXPIRED or ENDED without prompting",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("help missing %q:\n%s", want, got)
		}
	}
}

func TestRootHelpCoversRemoteApproverSurface(t *testing.T) {
	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)

	if code := root.Run([]string{"--help"}); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errOut.String())
	}

	got := out.String()
	for _, want := range []string{
		"remote-approver",
		"approver-devices",
		"--headless",
		"--socket /run/racg/pipeline.sock",
		"--approver-setup-out",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("help output missing %q", want)
		}
	}
	if strings.Contains(got, "phone-service") || strings.Contains(got, "phone bridge") {
		t.Fatalf("help output must not mention removed phone surface")
	}
	for _, banned := range []string{"service-authority", "service-broker", "service-admin", "service-agent", "apps/approver", "racg-approver"} {
		if strings.Contains(got, banned) {
			t.Fatalf("help output must not mention removed service-mode surface %q", banned)
		}
	}
}
