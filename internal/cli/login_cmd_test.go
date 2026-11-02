package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/itolstov/racg/internal/version"
)

func TestCLILoginStoresClientConfigAndRunUsesIt(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "client.json")
	t.Setenv("RACG_CLIENT_CONFIG", configPath)

	var createdWithAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/session/open":
			var req struct {
				ClientID    string `json:"client_id"`
				PairingCode string `json:"pairing_code"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode login: %v", err)
			}
			if req.ClientID != "agent-1" || req.PairingCode != "ABC123" {
				t.Fatalf("login req=%+v", req)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session_id":"sess1","session_token":"tok1","expires_at":"2030-01-01T00:00:00Z"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/requests":
			createdWithAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"request_id":"req1","status":"PENDING_APPROVAL"}`))
		default:
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)
	code := root.Run([]string{"login", "--host", ts.URL, "--pairing-code", "ABC123", "--client-id", "agent-1"})
	if code != 0 {
		t.Fatalf("login code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "logged_in=true") {
		t.Fatalf("login stdout=%q", out.String())
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("config not written: %v", err)
	}

	out.Reset()
	errOut.Reset()
	code = root.Run([]string{"run", "--no-wait", "--", "/bin/echo", "hi"})
	if code != 0 {
		t.Fatalf("run code=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if createdWithAuth != "Bearer tok1" {
		t.Fatalf("Authorization=%q", createdWithAuth)
	}
}

func TestCLILoginWarnsWhenServerVersionDiffers(t *testing.T) {
	for _, tc := range []struct {
		name          string
		serverVersion string
		want          string
	}{
		{name: "server older", serverVersion: "0.4.1", want: "server RACG 0.4.1 is older than client RACG "},
		{name: "server newer", serverVersion: "9.0.0", want: "client RACG " + version.Version + " is older than server RACG 9.0.0"},
		{name: "unknown old server", serverVersion: "", want: "server version is unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("RACG_CLIENT_CONFIG", filepath.Join(t.TempDir(), "client.json"))
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"session_id":"sess1","session_token":"tok","expires_at":"2030-01-01T00:00:00Z","server_version":%q}`, tc.serverVersion)
			}))
			defer ts.Close()

			var out, errOut bytes.Buffer
			code := NewRoot(&out, &errOut).Run([]string{"login", "--host", ts.URL, "--pairing-code", "ABC123"})
			if code != 0 {
				t.Fatalf("code=%d stderr=%s", code, errOut.String())
			}
			if !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("stderr=%q want %q", errOut.String(), tc.want)
			}
		})
	}
}

func TestCLILoginHelpExplainsProfilesAndVersionWarnings(t *testing.T) {
	var out, errOut bytes.Buffer
	code := NewRoot(&out, &errOut).Run([]string{"login", "--help"})
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut.String())
	}
	for _, want := range []string{
		"racg login --host server --pairing-code ABC123",
		"profile name is derived from the host",
		"never contacts GitHub",
		"never blocks login",
		"expired idle session is renewed by the next operational command",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("help missing %q:\n%s", want, out.String())
		}
	}
}

func TestCLILoginWithoutNameStoresAutoNamedProfileAndRequiresExplicitSelection(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("RACG_CLIENT_CONFIG", "")

	var createdWithAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/session/open":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session_id":"sess1","session_token":"tok-profile","expires_at":"2030-01-01T00:00:00Z"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/requests":
			createdWithAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"request_id":"req1","status":"PENDING_APPROVAL"}`))
		default:
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)
	code := root.Run([]string{"login", "--host", ts.URL, "--pairing-code", "ABC123"})
	if code != 0 {
		t.Fatalf("login code=%d stderr=%s", code, errOut.String())
	}
	profile := autoClientProfileName(ts.URL)
	for _, want := range []string{
		"profile: " + profile,
		"config_path: " + filepath.Join(configHome, "racg", "clients", profile+".json"),
		"hint: export RACG_CLIENT_NAME=" + profile,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("login stdout=%q want %q", out.String(), want)
		}
	}
	if _, err := os.Stat(filepath.Join(configHome, "racg", "clients", profile+".json")); err != nil {
		t.Fatalf("profile config not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(configHome, "racg", "active_client")); !os.IsNotExist(err) {
		t.Fatalf("active profile file should not exist err=%v", err)
	}

	out.Reset()
	errOut.Reset()
	code = root.Run([]string{"run", "--no-wait", "--", "/bin/echo", "hi"})
	if code == 0 {
		t.Fatalf("run without profile unexpectedly succeeded stdout=%s", out.String())
	}
	if !strings.Contains(errOut.String(), "client profile is required") {
		t.Fatalf("stderr=%q want explicit profile error", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = root.Run([]string{"run", "--name", profile, "--no-wait", "--", "/bin/echo", "hi"})
	if code != 0 {
		t.Fatalf("run code=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if createdWithAuth != "Bearer tok-profile" {
		t.Fatalf("Authorization=%q", createdWithAuth)
	}
}

func TestCLILoginAcceptsBareHostAndUsesHostProfileName(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("RACG_CLIENT_CONFIG", "")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/session/open" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"session_id":"sess1","session_token":"tok-profile","expires_at":"2030-01-01T00:00:00Z"}`))
	}))
	defer ts.Close()
	bareHost := strings.TrimPrefix(ts.URL, "http://")

	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)
	code := root.Run([]string{"login", "--host", bareHost, "--pairing-code", "ABC123"})
	if code != 0 {
		t.Fatalf("login code=%d stderr=%s", code, errOut.String())
	}
	profile := autoClientProfileName(bareHost)
	if !strings.Contains(out.String(), "host: "+ts.URL) {
		t.Fatalf("stdout=%q want normalized host %q", out.String(), ts.URL)
	}
	if !strings.Contains(out.String(), "profile: "+profile) {
		t.Fatalf("stdout=%q want profile %q", out.String(), profile)
	}
	if _, err := os.Stat(filepath.Join(configHome, "racg", "clients", profile+".json")); err != nil {
		t.Fatalf("profile config not written: %v", err)
	}
}

func TestAutoClientProfileNameOmitsDefaultPort(t *testing.T) {
	if got := autoClientProfileName("server"); got != "server" {
		t.Fatalf("profile=%q want server", got)
	}
	if got := autoClientProfileName("http://server:8777"); got != "server" {
		t.Fatalf("profile=%q want server", got)
	}
	if got := autoClientProfileName("http://server:8788"); got != "server" {
		t.Fatalf("profile=%q want server", got)
	}
	if got := autoClientProfileName("server:8788"); got != "server" {
		t.Fatalf("profile=%q want server", got)
	}
}

func TestResolveClientAuthNormalizesBareHostFlag(t *testing.T) {
	host, token, err := resolveClientAuth("server", "tok")
	if err != nil {
		t.Fatalf("resolveClientAuth: %v", err)
	}
	if host != "http://server:8777" || token != "tok" {
		t.Fatalf("host=%q token=%q", host, token)
	}

	host, token, err = resolveClientAuth("server:8788", "tok")
	if err != nil {
		t.Fatalf("resolveClientAuth: %v", err)
	}
	if host != "http://server:8788" || token != "tok" {
		t.Fatalf("host=%q token=%q", host, token)
	}
}

func TestCLIUseIsDisabled(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("RACG_CLIENT_CONFIG", "")

	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)
	code := root.Run([]string{"use", "server-b"})
	if code == 0 {
		t.Fatalf("use unexpectedly succeeded stdout=%s", out.String())
	}
	for _, want := range []string{
		"racg use is disabled",
		"export RACG_CLIENT_NAME=server-b",
		"racg run --name server-b",
	} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("stderr=%q want %q", errOut.String(), want)
		}
	}
}

func TestResolveClientAuthRequiresExplicitProfile(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("RACG_CLIENT_CONFIG", "")

	if _, err := saveNamedClientConfig("server-b", clientConfig{Host: "http://b", Token: "tok-b"}); err != nil {
		t.Fatalf("save server-b: %v", err)
	}

	host, token, err := resolveClientAuth("", "")
	if err == nil {
		t.Fatalf("resolveClientAuth unexpectedly succeeded host=%q token=%q", host, token)
	}
	if !strings.Contains(err.Error(), "client profile is required") {
		t.Fatalf("err=%v want explicit profile error", err)
	}

	host, token, err = resolveClientAuthNamed("", "", "server-b")
	if err != nil {
		t.Fatalf("resolveClientAuthNamed: %v", err)
	}
	if host != "http://b:8777" || token != "tok-b" {
		t.Fatalf("host=%q token=%q", host, token)
	}

	t.Setenv("RACG_CLIENT_NAME", "server-b")
	host, token, err = resolveClientAuth("", "")
	if err != nil {
		t.Fatalf("resolveClientAuth with env: %v", err)
	}
	if host != "http://b:8777" || token != "tok-b" {
		t.Fatalf("host=%q token=%q", host, token)
	}
}

func TestCLILogoutRemovesClientConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "client.json")
	t.Setenv("RACG_CLIENT_CONFIG", configPath)
	if err := saveClientConfig(clientConfig{Host: "http://example", Token: "tok"}); err != nil {
		t.Fatalf("saveClientConfig: %v", err)
	}

	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)
	code := root.Run([]string{"logout"})
	if code != 0 {
		t.Fatalf("logout code=%d stderr=%s", code, errOut.String())
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("config still exists err=%v", err)
	}
}

func TestCLISessionStatusUsesStoredClientConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "client.json")
	t.Setenv("RACG_CLIENT_CONFIG", configPath)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/session/me" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer tok1" {
			t.Fatalf("Authorization=%q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"session_id":"sess1","client_id":"agent-1","role":"agent","expires_at":"2030-01-01T00:00:00Z","privilege_mode":"root"}`))
	}))
	defer ts.Close()

	if err := saveClientConfig(clientConfig{Host: ts.URL, Token: "tok1"}); err != nil {
		t.Fatalf("saveClientConfig: %v", err)
	}

	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRoot(&out, &errOut)
	code := root.Run([]string{"session", "status"})
	if code != 0 {
		t.Fatalf("session status code=%d stderr=%s", code, errOut.String())
	}
	for _, want := range []string{"host: " + ts.URL, "session_id: sess1", "client_id: agent-1", "role: agent"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("stdout=%q want %q", out.String(), want)
		}
	}
}
