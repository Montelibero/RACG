package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTLSServer stands in for a racg server: the same mux is served on a
// plain port and on an httptest TLS port. /v1/tls/enable reports the TLS
// port and its certificate fingerprint, like the real server does.
type fakeTLSServer struct {
	plain *httptest.Server
	tls   *httptest.Server
	sha   string

	mu          sync.Mutex
	enabled     bool
	enablePort  int
	plainHits   int
	tlsHits     int
	sessionOpen int
}

func newFakeTLSServer(t *testing.T, supportsTLS bool) *fakeTLSServer {
	t.Helper()
	f := &fakeTLSServer{}
	mux := http.NewServeMux()
	count := func(hit *int) {
		f.mu.Lock()
		*hit++
		f.mu.Unlock()
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		count(&f.plainHits)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/v1/session/me", func(w http.ResponseWriter, r *http.Request) {
		count(&f.tlsHits)
		if r.TLS == nil {
			http.Error(w, "session/me must go over HTTPS once the profile pins one", http.StatusInternalServerError)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok1" {
			http.Error(w, `{"error":{"code":"UNAUTHORIZED"}}`, http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"session_id":"sess1","client_id":"agent-1","role":"agent","expires_at":"2030-01-01T00:00:00Z","privilege_mode":"root"}`))
	})
	mux.HandleFunc("/v1/session/open", func(w http.ResponseWriter, r *http.Request) {
		count(&f.sessionOpen)
		_, _ = w.Write([]byte(`{"session_id":"sess1","session_token":"tok1","expires_at":"2030-01-01T00:00:00Z","server_version":"` + testServerVersion + `"}`))
	})
	if supportsTLS {
		registerTLSRoutes(mux, f)
	}
	f.tls = httptest.NewTLSServer(mux)
	f.plain = httptest.NewServer(mux)
	sum := sha256.Sum256(f.tls.Certificate().Raw)
	f.sha = hex.EncodeToString(sum[:])
	t.Cleanup(func() {
		f.plain.Close()
		f.tls.Close()
	})
	return f
}

// registerTLSRoutes implements the server side of /v1/tls* on the fake.
func registerTLSRoutes(mux *http.ServeMux, f *fakeTLSServer) {
	mux.HandleFunc("/v1/tls", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.plainHits++
		port := 0
		if f.enabled {
			port = f.tlsPort()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": f.enabled, "port": port, "cert_sha256": f.sha})
	})
	mux.HandleFunc("/v1/tls/enable", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Port int `json:"port"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.plainHits++
		f.enabled, f.enablePort = true, in.Port
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": true, "port": f.tlsPort(), "cert_sha256": f.sha})
	})
	mux.HandleFunc("/v1/tls/disable", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.plainHits++
		f.enabled = false
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false, "port": 0, "cert_sha256": f.sha})
	})
}

const testServerVersion = "0.0.1"

func (f *fakeTLSServer) tlsPort() int {
	return f.tls.Listener.Addr().(*net.TCPAddr).Port
}

func (f *fakeTLSServer) tlsURL() string {
	return "https://127.0.0.1:" + strconv.Itoa(f.tlsPort())
}

func (f *fakeTLSServer) requestedPort() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enablePort
}

func useTestProfile(t *testing.T, host string) string {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "client.json")
	t.Setenv("RACG_CLIENT_CONFIG", configPath)
	t.Setenv("RACG_CLIENT_NAME", "")
	if err := saveClientConfig(clientConfig{Host: host, Token: "tok1"}); err != nil {
		t.Fatalf("save profile: %v", err)
	}
	return configPath
}

func loadTestProfile(t *testing.T) clientConfig {
	t.Helper()
	cfg, err := loadClientConfig()
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	return cfg
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := NewRoot(&out, &errOut).Run(args)
	return code, out.String(), errOut.String()
}

func TestTLSEnablePinsHTTPSIntoProfile(t *testing.T) {
	f := newFakeTLSServer(t, true)
	useTestProfile(t, f.plain.URL)

	code, out, errOut := runCLI(t, "tls", "enable")
	if code != 0 {
		t.Fatalf("tls enable code=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"tls: " + f.tlsURL() + "\n", "cert_sha256: " + f.sha + "\n", "profile: " + os.Getenv("RACG_CLIENT_CONFIG") + "\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	cfg := loadTestProfile(t)
	if cfg.Host != f.plain.URL || cfg.TLSPort != f.tlsPort() || cfg.TLSSHA256 != f.sha {
		t.Fatalf("profile=%+v", cfg)
	}
	if f.requestedPort() != 0 {
		t.Fatalf("server asked for port %d, want default", f.requestedPort())
	}

	// Every later command of the profile goes over the pinned HTTPS port.
	ep, err := resolveClientEndpoint("", "", "")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if ep.TLS == nil || ep.Host != f.plain.URL {
		t.Fatalf("endpoint=%+v", ep)
	}
	client, err := newRACGClientFor(ep, io.Discard)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if client.baseURL != f.tlsURL() || client.tlsURL != f.tlsURL() {
		t.Fatalf("baseURL=%q tlsURL=%q", client.baseURL, client.tlsURL)
	}
	resp, err := client.http.Get(client.baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET over pinned HTTPS: %v", err)
	}
	resp.Body.Close()

	code, out, errOut = runCLI(t, "session", "status")
	if code != 0 {
		t.Fatalf("session status code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "host: "+f.plain.URL+"\n") || !strings.Contains(out, "tls: "+f.tlsURL()+"\n") || !strings.Contains(out, "session_id: sess1") {
		t.Fatalf("session status stdout=%q", out)
	}

	// A --port request reaches the server; the status command shows both sides.
	code, out, errOut = runCLI(t, "tls", "enable", "--port", "9000")
	if code != 0 {
		t.Fatalf("tls enable --port code=%d stderr=%s", code, errOut)
	}
	if f.requestedPort() != 9000 {
		t.Fatalf("server asked for port %d, want 9000", f.requestedPort())
	}
	code, out, errOut = runCLI(t, "tls", "status")
	if code != 0 {
		t.Fatalf("tls status code=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"tls: " + f.tlsURL() + "\n", "cert_sha256: " + f.sha + "\n", "server_tls: enabled on port " + strconv.Itoa(f.tlsPort()) + "\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status missing %q:\n%s", want, out)
		}
	}

	// A tampered fingerprint fails closed as TLS_PIN_MISMATCH; no HTTP fallback.
	cfg.TLSSHA256 = strings.Repeat("ab", 32)
	if err := saveClientConfig(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	ep, _ = resolveClientEndpoint("", "", "")
	client, err = newRACGClientFor(ep, io.Discard)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	_, err = client.http.Get(client.baseURL + "/healthz")
	if !errors.Is(err, errTLSPinMismatch) {
		t.Fatalf("wrong pin: got %v, want TLS_PIN_MISMATCH", err)
	}
	_, _, errOut = runCLI(t, "session", "status")
	if !strings.Contains(errOut, "TLS_PIN_MISMATCH") || !strings.Contains(errOut, "racg tls enable") {
		t.Fatalf("pin mismatch stderr=%q", errOut)
	}
}

func TestTLSEnableOnServerWithoutTLSSaysToUpdate(t *testing.T) {
	f := newFakeTLSServer(t, false) // an older racg: no /v1/tls routes at all
	useTestProfile(t, f.plain.URL)

	code, _, errOut := runCLI(t, "tls", "enable")
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "404") || !strings.Contains(errOut, "update racg on the server") {
		t.Fatalf("stderr=%q", errOut)
	}
	if cfg := loadTestProfile(t); cfg.TLSPort != 0 || cfg.TLSSHA256 != "" {
		t.Fatalf("profile changed: %+v", cfg)
	}
	code, out, _ := runCLI(t, "tls", "status")
	if code != 0 || !strings.Contains(out, "server_tls: unsupported") || !strings.Contains(out, "tls: off") {
		t.Fatalf("status code=%d stdout=%q", code, out)
	}
}

func TestTLSStatusAfterServerRestartPointsToEnable(t *testing.T) {
	f := newFakeTLSServer(t, true)
	useTestProfile(t, f.plain.URL)

	code, _, errOut := runCLI(t, "tls", "enable")
	if code != 0 {
		t.Fatalf("enable code=%d stderr=%s", code, errOut)
	}
	f.mu.Lock()
	f.enabled = false // the server restarted: the port is closed again
	f.mu.Unlock()

	code, out, errOut := runCLI(t, "tls", "status")
	if code != 0 {
		t.Fatalf("status code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "tls: "+f.tlsURL()+"\n") || !strings.Contains(out, "server_tls: disabled\n") || !strings.Contains(out, "run racg tls enable again") {
		t.Fatalf("status stdout=%q", out)
	}
}

func TestTLSDisableReturnsProfileToHTTP(t *testing.T) {
	f := newFakeTLSServer(t, true)
	useTestProfile(t, f.plain.URL)
	cfg := loadTestProfile(t)
	cfg.TLSPort, cfg.TLSSHA256 = f.tlsPort(), f.sha
	if err := saveClientConfig(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}

	code, out, errOut := runCLI(t, "tls", "disable")
	if code != 0 {
		t.Fatalf("disable code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "tls: off\n") {
		t.Fatalf("stdout=%q", out)
	}
	cfg = loadTestProfile(t)
	if cfg.TLSPort != 0 || cfg.TLSSHA256 != "" {
		t.Fatalf("profile still pinned: %+v", cfg)
	}
	f.mu.Lock()
	enabled := f.enabled
	f.mu.Unlock()
	if enabled {
		t.Fatal("server was not asked to close the port")
	}
	ep, _ := resolveClientEndpoint("", "", "")
	if ep.TLS != nil {
		t.Fatalf("endpoint still has TLS: %+v", ep)
	}
}

func TestTLSHeadlessServerExplainsItself(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"code":"TLS_UNAVAILABLE","message":"headless"}}`, http.StatusNotFound)
	}))
	defer plain.Close()
	useTestProfile(t, plain.URL)

	code, _, errOut := runCLI(t, "tls", "enable")
	if code != 1 || !strings.Contains(errOut, "headless") || !strings.Contains(errOut, "interactive racg serve") {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
}

func TestTLSCommandsNeedASavedProfile(t *testing.T) {
	t.Setenv("RACG_CLIENT_CONFIG", filepath.Join(t.TempDir(), "none.json"))
	t.Setenv("RACG_CLIENT_NAME", "")
	for _, args := range [][]string{{"tls", "enable"}, {"tls", "disable"}, {"tls", "status"}} {
		code, _, errOut := runCLI(t, args...)
		if code != 2 || !strings.Contains(errOut, "client profile") {
			t.Fatalf("%v: code=%d stderr=%q", args, code, errOut)
		}
	}
}

func TestTLSLoginKeepsPinnedHTTPS(t *testing.T) {
	f := newFakeTLSServer(t, true)
	useTestProfile(t, f.plain.URL)
	cfg := loadTestProfile(t)
	cfg.TLSPort, cfg.TLSSHA256 = f.tlsPort(), f.sha
	if err := saveClientConfig(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}

	code, out, errOut := runCLI(t, "login", "--host", f.plain.URL, "--pairing-code", "ABC123")
	if code != 0 {
		t.Fatalf("login code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "tls: "+f.tlsURL()+"\n") {
		t.Fatalf("login stdout=%q", out)
	}
	cfg = loadTestProfile(t)
	if cfg.Token != "tok1" || cfg.TLSPort != f.tlsPort() || cfg.TLSSHA256 != f.sha {
		t.Fatalf("profile after login=%+v", cfg)
	}

	// Logging in to another server does not carry the pin over.
	other := newFakeTLSServer(t, true)
	code, out, _ = runCLI(t, "login", "--host", other.plain.URL, "--pairing-code", "ABC123")
	if code != 0 || strings.Contains(out, "tls: https://") {
		t.Fatalf("login elsewhere code=%d stdout=%q", code, out)
	}
	if cfg := loadTestProfile(t); cfg.TLSPort != 0 || cfg.TLSSHA256 != "" {
		t.Fatalf("pin carried to another server: %+v", cfg)
	}
}

func TestTLSHelpIsDiscoverable(t *testing.T) {
	code, out, _ := runCLI(t, "tls", "--help")
	if code != 0 {
		t.Fatalf("code=%d", code)
	}
	for _, want := range []string{"usage: racg tls <enable|disable|status>", "enable [--port N]", "disable", "status", "run racg tls enable again", "update racg on the server"} {
		if !strings.Contains(out, want) {
			t.Fatalf("tls help missing %q:\n%s", want, out)
		}
	}
	code, _, errOut := runCLI(t, "tls", "bogus")
	if code != 2 || !strings.Contains(errOut, "unknown racg tls subcommand") {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	code, out, _ = runCLI(t, "--help")
	if code != 0 {
		t.Fatalf("code=%d", code)
	}
	for _, want := range []string{"  tls        on-demand HTTPS for a saved client profile: enable, disable, status", "https on demand", "racg tls enable [--port N] [--name PROFILE]", "After a server restart the HTTPS port is closed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("root help missing %q", want)
		}
	}
}

// Named profiles (no RACG_CLIENT_CONFIG): the path login, tls enable and a
// second login without --name take in a normal shell.
func TestTLSNamedProfileSurvivesSecondLoginWithoutName(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("RACG_CLIENT_CONFIG", "")
	t.Setenv("RACG_CLIENT_NAME", "")
	f := newFakeTLSServer(t, true)

	if code, _, errOut := runCLI(t, "login", "--host", f.plain.URL, "--pairing-code", "ABC123"); code != 0 {
		t.Fatalf("login: %d %s", code, errOut)
	}
	profile := autoClientProfileName(f.plain.URL)
	if code, out, errOut := runCLI(t, "tls", "enable", "--name", profile); code != 0 {
		t.Fatalf("tls enable: %d %s", code, errOut)
	} else if !strings.Contains(out, "profile: "+profile+"\n") {
		t.Fatalf("tls enable stdout=%q", out)
	}
	path, _ := clientProfilePath(profile)
	cfg, err := loadNamedClientConfig(profile)
	if err != nil || cfg.TLSPort != f.tlsPort() || cfg.TLSSHA256 != f.sha {
		t.Fatalf("profile after enable: %+v err=%v", cfg, err)
	}

	// racg login again without --name: the host-derived profile keeps the pin.
	if code, out, errOut := runCLI(t, "login", "--host", f.plain.URL, "--pairing-code", "ABC123"); code != 0 {
		t.Fatalf("second login: %d %s", code, errOut)
	} else if !strings.Contains(out, "tls: "+f.tlsURL()+"\n") {
		t.Fatalf("second login stdout=%q", out)
	}
	if cfg, err = loadNamedClientConfig(profile); err != nil || cfg.TLSPort != f.tlsPort() || cfg.TLSSHA256 != f.sha {
		t.Fatalf("profile after second login: %+v err=%v", cfg, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("profile path: %v", err)
	}

	// RACG_CLIENT_NAME selects the profile for status and disable.
	t.Setenv("RACG_CLIENT_NAME", profile)
	if code, out, errOut := runCLI(t, "tls", "status"); code != 0 || !strings.Contains(out, "tls: "+f.tlsURL()+"\n") {
		t.Fatalf("tls status: %d %q %s", code, out, errOut)
	}
	if code, out, errOut := runCLI(t, "tls", "disable"); code != 0 || !strings.Contains(out, "tls: off\n") {
		t.Fatalf("tls disable: %d %q %s", code, out, errOut)
	}
	if cfg, err = loadNamedClientConfig(profile); err != nil || cfg.TLSPort != 0 || cfg.TLSSHA256 != "" {
		t.Fatalf("profile after disable: %+v err=%v", cfg, err)
	}
}

func TestTLSPinMismatchInsideRunFailsFast(t *testing.T) {
	if isRetryableWaitError(fmt.Errorf("wrapped: %w", errTLSPinMismatch)) {
		t.Fatal("a certificate mismatch must not be treated as a retryable wait error")
	}
	f := newFakeTLSServer(t, true)
	useTestProfile(t, f.plain.URL)
	cfg := loadTestProfile(t)
	cfg.TLSPort, cfg.TLSSHA256 = f.tlsPort(), strings.Repeat("ab", 32)
	if err := saveClientConfig(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	// The wait loop gets the same error again and again; it must stop at once,
	// not for the default 5 minute reconnect window.
	start := time.Now()
	code, _, errOut := runCLI(t, "run", "--reconnect-timeout", "4m", "--", "/bin/echo", "hi")
	if code == 0 || !strings.Contains(errOut, "TLS_PIN_MISMATCH") {
		t.Fatalf("run code=%d stderr=%q", code, errOut)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("run retried a pin mismatch for %s", elapsed)
	}
}

func TestTLSExplicitHostToAnotherServerStaysHTTP(t *testing.T) {
	f := newFakeTLSServer(t, true)
	useTestProfile(t, f.plain.URL)
	cfg := loadTestProfile(t)
	cfg.TLSPort, cfg.TLSSHA256 = f.tlsPort(), f.sha
	if err := saveClientConfig(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte("other"))
		}
	}))
	defer other.Close()

	ep, err := resolveClientEndpoint(other.URL, "", "")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if ep.Host != other.URL || ep.TLS != nil {
		t.Fatalf("endpoint=%+v, want plain HTTP to the explicit host", ep)
	}
	client, err := newRACGClientFor(ep, io.Discard)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	resp, err := client.http.Get(client.baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.TLS != nil || resp.StatusCode != 200 {
		t.Fatalf("response: tls=%v status=%d", resp.TLS, resp.StatusCode)
	}
}

func TestTLSPinnedTransportKeepsDefaultTimeouts(t *testing.T) {
	transport, err := pinnedTransport(strings.Repeat("cd", 32))
	if err != nil {
		t.Fatalf("pinnedTransport: %v", err)
	}
	base := http.DefaultTransport.(*http.Transport)
	if transport.TLSHandshakeTimeout != base.TLSHandshakeTimeout || transport.IdleConnTimeout != base.IdleConnTimeout || transport.Proxy == nil {
		t.Fatalf("pinned transport lost the default dial/handshake/proxy settings: %+v", transport)
	}
	if transport.TLSClientConfig == nil || !transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.VerifyConnection == nil {
		t.Fatalf("pinned transport TLS config=%+v", transport.TLSClientConfig)
	}
	if _, err := pinnedTransport("zz"); err == nil {
		t.Fatal("invalid fingerprint accepted")
	}
}

func TestTLSStatusHeadlessAndDesync(t *testing.T) {
	headless := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"code":"TLS_UNAVAILABLE","message":"headless"}}`, http.StatusNotFound)
	}))
	defer headless.Close()
	useTestProfile(t, headless.URL)
	if code, out, _ := runCLI(t, "tls", "status"); code != 0 || !strings.Contains(out, "headless") || strings.Contains(out, "update racg") {
		t.Fatalf("headless status: code=%d stdout=%q", code, out)
	}

	// The profile pins a port the server no longer uses.
	f := newFakeTLSServer(t, true)
	useTestProfile(t, f.plain.URL)
	cfg := loadTestProfile(t)
	cfg.TLSPort, cfg.TLSSHA256 = f.tlsPort()+1, f.sha
	if err := saveClientConfig(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	f.mu.Lock()
	f.enabled = true // the server has the port open on its real port
	f.mu.Unlock()
	if code, out, _ := runCLI(t, "tls", "status"); code != 0 || !strings.Contains(out, "hint: the profile pins a different port or certificate") {
		t.Fatalf("desync status: code=%d stdout=%q", code, out)
	}
}

// pinMismatchTransport answers the renew POST and fails everything else the
// way the pinned transport does: a *url.Error wrapping errTLSPinMismatch.
type pinMismatchTransport struct{}

func (pinMismatchTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && req.URL.Path == "/v1/session/renew" {
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"request_id":"ren1","status":"PENDING_APPROVAL"}`)),
			Request:    req,
		}, nil
	}
	return nil, &url.Error{Op: "Get", URL: req.URL.String(), Err: fmt.Errorf("%w: test", errTLSPinMismatch)}
}

func TestTLSPinMismatchStopsWaitAndRenewLoops(t *testing.T) {
	client := &racgClient{baseURL: "https://127.0.0.1:1", token: "tok", http: &http.Client{Transport: pinMismatchTransport{}}, notice: io.Discard}
	start := time.Now()
	_, err := client.waitRequestWithOptions("req1", requestWaitOptions{ReconnectTimeout: time.Minute, PollInterval: 20 * time.Millisecond, StatusWriter: io.Discard, OutputWriter: io.Discard})
	if !errors.Is(err, errTLSPinMismatch) {
		t.Fatalf("wait loop: got %v, want TLS_PIN_MISMATCH", err)
	}
	if err := client.renewSession(context.Background(), nil); !errors.Is(err, errTLSPinMismatch) {
		t.Fatalf("renew loop: got %v, want TLS_PIN_MISMATCH", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("loops kept retrying a pin mismatch for %s", elapsed)
	}
}

func TestTLSSubcommandsRejectPositionalArguments(t *testing.T) {
	f := newFakeTLSServer(t, true)
	useTestProfile(t, f.plain.URL)
	for _, args := range [][]string{{"tls", "enable", "9000"}, {"tls", "status", "extra"}} {
		if code, _, errOut := runCLI(t, args...); code != 2 || !strings.Contains(errOut, "unexpected argument") {
			t.Fatalf("%v: code=%d stderr=%q", args, code, errOut)
		}
	}
	if cfg := loadTestProfile(t); cfg.TLSPort != 0 {
		t.Fatalf("positional port opened HTTPS: %+v", cfg)
	}
}
