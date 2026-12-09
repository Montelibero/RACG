package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/itolstov/racg/internal/config"
)

// startTestServer runs an interactive server on an ephemeral 127.0.0.1 port.
func startTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.Defaults()
	cfg.DBPath = "file::memory:?cache=shared"
	cfg.ListenAddr = "127.0.0.1"
	cfg.Port = 0
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if s.tls == nil {
		t.Fatal("interactive server has no TLS port")
	}
	s.tls.certDir = t.TempDir()

	ready := make(chan struct{})
	errCh := make(chan error, 1)
	go func() { errCh <- s.Run(context.Background(), ready) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	t.Cleanup(func() {
		_ = s.ln.Close()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
		}
	})
	return s
}

// openTestSession pairs a client and returns its bearer token.
func openTestSession(t *testing.T, s *Server, clientID string) string {
	t.Helper()
	body := []byte(`{"client_id":"` + clientID + `","pairing_code":"` + s.PairingCode() + `"}`)
	req := httptest.NewRequest(http.MethodPost, "http://example/v1/session/open", bytes.NewReader(body))
	rw := httptest.NewRecorder()
	s.Handler().ServeHTTP(rw, req)
	if rw.Code != 200 {
		t.Fatalf("open session: %d %s", rw.Code, rw.Body.String())
	}
	var resp struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &resp); err != nil || resp.SessionToken == "" {
		t.Fatalf("open session body: %s", rw.Body.String())
	}
	return resp.SessionToken
}

// pinnedClient trusts exactly the given certificate fingerprint.
func pinnedClient(fingerprint string) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != fingerprint {
				return errors.New("pin mismatch")
			}
			return nil
		},
	}}}
}

func TestTLSPortServesSameHandlerOverPinnedHTTPS(t *testing.T) {
	s := startTestServer(t)

	before := s.TLSStatus()
	if before.Enabled || before.Port != 0 {
		t.Fatalf("TLS must start closed: %+v", before)
	}

	st, err := s.tls.TLSEnable(0)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !st.Enabled || st.Port <= 0 {
		t.Fatalf("status=%+v", st)
	}
	if len(st.CertSHA256) != 64 {
		t.Fatalf("cert_sha256=%q", st.CertSHA256)
	}
	if got := s.TLSStatus(); !got.Enabled || got.Port != st.Port || got.CertSHA256 != st.CertSHA256 {
		t.Fatalf("TLSStatus=%+v, want %+v", got, st)
	}

	httpsURL := fmt.Sprintf("https://127.0.0.1:%d/healthz", st.Port)
	resp, err := pinnedClient(st.CertSHA256).Get(httpsURL)
	if err != nil {
		t.Fatalf("pinned GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("pinned GET: %d %q", resp.StatusCode, body)
	}

	// A different pin is rejected during the handshake.
	_, err = pinnedClient("0000000000000000000000000000000000000000000000000000000000000000").Get(httpsURL)
	if err == nil || !strings.Contains(err.Error(), "pin mismatch") {
		t.Fatalf("wrong pin must fail the handshake, got %v", err)
	}
	// Without a pin the self-signed certificate is not trusted by system roots.
	_, err = http.Get(httpsURL)
	if err == nil {
		t.Fatal("self-signed certificate must not pass system root verification")
	}

	// The plain port keeps serving as before.
	resp, err = http.Get("http://" + s.Addr() + "/healthz")
	if err != nil {
		t.Fatalf("plain GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("plain GET: %d", resp.StatusCode)
	}

	// /v1/info advertises the port; the endpoint is the same handler.
	resp, err = pinnedClient(st.CertSHA256).Get(fmt.Sprintf("https://127.0.0.1:%d/v1/info", st.Port))
	if err != nil {
		t.Fatalf("pinned info: %v", err)
	}
	var info struct {
		TLS struct {
			Available  bool   `json:"available"`
			Enabled    bool   `json:"enabled"`
			Port       int    `json:"port"`
			CertSHA256 string `json:"cert_sha256"`
		} `json:"tls"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatalf("info decode: %v", err)
	}
	resp.Body.Close()
	if !info.TLS.Available || !info.TLS.Enabled || info.TLS.Port != st.Port || info.TLS.CertSHA256 != st.CertSHA256 {
		t.Fatalf("info.tls=%+v", info.TLS)
	}
}

func TestTLSPortDisableClosesPortAndCertificatePersists(t *testing.T) {
	s := startTestServer(t)
	dir := s.tls.certDir

	st, err := s.tls.TLSEnable(0)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls.crt")); err != nil {
		t.Fatalf("certificate not persisted: %v", err)
	}
	keyInfo, err := os.Stat(filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatalf("key not persisted: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key mode=%v, want 0600", keyInfo.Mode().Perm())
	}

	if off := s.tls.TLSDisable(); off.Enabled || off.Port != 0 {
		t.Fatalf("disable=%+v", off)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(st.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		conn.Close()
		t.Fatalf("TLS port %s still open after disable", addr)
	}

	// Re-enabling keeps the persisted certificate, so pinned agents keep working.
	again, err := s.tls.TLSEnable(0)
	if err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if again.CertSHA256 != st.CertSHA256 {
		t.Fatalf("certificate changed: %s != %s", again.CertSHA256, st.CertSHA256)
	}

	// A fresh server process (restart) loads the same certificate from disk.
	other := newTLSPort(config.Config{ListenAddr: "127.0.0.1"}, func() http.Handler { return http.NotFoundHandler() }, func() int { return 0 }, "host")
	other.certDir = dir
	defer other.Close()
	afterRestart, err := other.TLSEnable(0)
	if err != nil {
		t.Fatalf("enable after restart: %v", err)
	}
	if afterRestart.CertSHA256 != st.CertSHA256 {
		t.Fatalf("certificate changed across restarts: %s != %s", afterRestart.CertSHA256, st.CertSHA256)
	}
}

func TestTLSPortBusyPortMovesToNextFree(t *testing.T) {
	s := startTestServer(t)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("busy listener: %v", err)
	}
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port

	st, err := s.tls.TLSEnable(busyPort)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if st.Port <= busyPort || st.Port > busyPort+9 {
		t.Fatalf("port=%d, want one of the nine after busy %d", st.Port, busyPort)
	}
	// Asking again keeps the open listener.
	again, err := s.tls.TLSEnable(busyPort)
	if err != nil || again.Port != st.Port {
		t.Fatalf("second enable=%+v err=%v, want port %d", again, err, st.Port)
	}
	// Asking for the actual port is idempotent too, and a different port
	// reopens there and releases the old one.
	if same, err := s.tls.TLSEnable(st.Port); err != nil || same.Port != st.Port {
		t.Fatalf("enable with actual port=%+v err=%v, want %d", same, err, st.Port)
	}
	moved, err := s.tls.TLSEnable(st.Port + 1)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if !moved.Enabled || moved.Port != st.Port+1 {
		t.Fatalf("moved=%+v, want %d", moved, st.Port+1)
	}
	// Port 0 after that keeps the open listener instead of moving again.
	kept, err := s.tls.TLSEnable(0)
	if err != nil || kept.Port != moved.Port {
		t.Fatalf("enable with default port=%+v err=%v, want %d", kept, err, moved.Port)
	}
	if _, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(st.Port)), time.Second); err == nil {
		t.Fatalf("old port %d still open", st.Port)
	}
}

func TestTLSEndpointsLifecycle(t *testing.T) {
	s := startTestServer(t)
	tok := openTestSession(t, s, "agent")

	call := func(method, path, token, body string) (int, []byte) {
		t.Helper()
		req := httptest.NewRequest(method, "http://example"+path, bytes.NewReader([]byte(body)))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rw := httptest.NewRecorder()
		s.Handler().ServeHTTP(rw, req)
		return rw.Code, rw.Body.Bytes()
	}

	if code, _ := call(http.MethodGet, "/v1/tls", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("status without token: %d", code)
	}
	if code, _ := call(http.MethodPost, "/v1/tls/enable", "", "{}"); code != http.StatusUnauthorized {
		t.Fatalf("enable without token: %d", code)
	}

	code, body := call(http.MethodGet, "/v1/tls", tok, "")
	if code != 200 || !bytes.Contains(body, []byte(`"enabled":false`)) {
		t.Fatalf("status: %d %s", code, body)
	}

	code, body = call(http.MethodPost, "/v1/tls/enable", tok, `{"port":0}`)
	if code != 200 {
		t.Fatalf("enable: %d %s", code, body)
	}
	var st httpapiTLSStatus
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("enable decode: %v", err)
	}
	if !st.Enabled || st.Port <= 0 || len(st.CertSHA256) != 64 {
		t.Fatalf("enable body=%+v", st)
	}
	// Enabling again is idempotent.
	code, body2 := call(http.MethodPost, "/v1/tls/enable", tok, `{}`)
	var again httpapiTLSStatus
	_ = json.Unmarshal(body2, &again)
	if code != 200 || again.Port != st.Port || again.CertSHA256 != st.CertSHA256 {
		t.Fatalf("second enable: %d %+v", code, again)
	}

	code, body = call(http.MethodGet, "/v1/tls", tok, "")
	if code != 200 || !bytes.Contains(body, []byte(`"enabled":true`)) {
		t.Fatalf("status after enable: %d %s", code, body)
	}

	if code, _ := call(http.MethodGet, "/v1/tls/enable", tok, ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET enable: %d", code)
	}

	code, body = call(http.MethodPost, "/v1/tls/disable", tok, "{}")
	if code != 200 || !bytes.Contains(body, []byte(`"enabled":false`)) {
		t.Fatalf("disable: %d %s", code, body)
	}
	code, body = call(http.MethodGet, "/v1/tls", tok, "")
	if code != 200 || !bytes.Contains(body, []byte(`"enabled":false`)) || !bytes.Contains(body, []byte(st.CertSHA256)) {
		t.Fatalf("status after disable: %d %s", code, body)
	}
}

func TestTLSEndpointsReportHeadlessPipeline(t *testing.T) {
	cfg := config.Defaults()
	cfg.DBPath = "file::memory:?cache=shared"
	cfg.ListenAddr = ""
	cfg.SocketPath = filepath.Join(t.TempDir(), "pipeline.sock")
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Store().Close()
	if s.tls != nil {
		t.Fatal("headless pipeline must not open a TLS port")
	}
	if st := s.TLSStatus(); st.Enabled || st.Port != 0 {
		t.Fatalf("TLSStatus=%+v", st)
	}

	tok := openTestSession(t, s, "agent")
	for _, path := range []string{"/v1/tls", "/v1/tls/enable", "/v1/tls/disable"} {
		method := http.MethodGet
		if path != "/v1/tls" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "http://example"+path, bytes.NewReader([]byte("{}")))
		req.Header.Set("Authorization", "Bearer "+tok)
		rw := httptest.NewRecorder()
		s.Handler().ServeHTTP(rw, req)
		if rw.Code != http.StatusNotFound || !bytes.Contains(rw.Body.Bytes(), []byte("TLS_UNAVAILABLE")) {
			t.Fatalf("%s: %d %s", path, rw.Code, rw.Body.String())
		}
	}

	rw := httptest.NewRecorder()
	s.Handler().ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "http://example/v1/info", nil))
	if !bytes.Contains(rw.Body.Bytes(), []byte(`"tls":{"available":false}`)) {
		t.Fatalf("info: %s", rw.Body.String())
	}
}

// httpapiTLSStatus mirrors the /v1/tls response.
type httpapiTLSStatus struct {
	Enabled    bool   `json:"enabled"`
	Port       int    `json:"port"`
	CertSHA256 string `json:"cert_sha256"`
}

func TestTLSEnableRejectsInvalidInput(t *testing.T) {
	s := startTestServer(t)
	tok := openTestSession(t, s, "agent")
	call := func(method, body string) (int, []byte) {
		t.Helper()
		req := httptest.NewRequest(method, "http://example/v1/tls/enable", bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "Bearer "+tok)
		rw := httptest.NewRecorder()
		s.Handler().ServeHTTP(rw, req)
		return rw.Code, rw.Body.Bytes()
	}
	for _, body := range []string{`{"port": "eight"}`, `{"port": 70000}`, `{"port": -1}`, `not json`} {
		code, resp := call(http.MethodPost, body)
		if code != http.StatusBadRequest || !bytes.Contains(resp, []byte("BAD_REQUEST")) {
			t.Fatalf("body %q: %d %s", body, code, resp)
		}
	}
	if st := s.TLSStatus(); st.Enabled {
		t.Fatalf("invalid requests must not open a port: %+v", st)
	}
	// An empty body and an absent port mean the default port.
	if code, resp := call(http.MethodPost, ""); code != 200 || !bytes.Contains(resp, []byte(`"enabled":true`)) {
		t.Fatalf("empty body: %d %s", code, resp)
	}
}

func TestTLSPortRecreatesHalfWrittenCertificate(t *testing.T) {
	s := startTestServer(t)
	dir := s.tls.certDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// A crash between the two writes leaves only the key behind.
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), []byte("garbage"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	st, err := s.tls.TLSEnable(0)
	if err != nil {
		t.Fatalf("enable with half-written pair: %v", err)
	}
	if len(st.CertSHA256) != 64 {
		t.Fatalf("status=%+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls.crt")); err != nil {
		t.Fatalf("certificate not recreated: %v", err)
	}
	// An unreadable file (not a missing one) is reported, not overwritten.
	s.tls.TLSDisable()
	s.tls.cert, s.tls.sha256 = tls.Certificate{}, ""
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), []byte("not a certificate"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := s.tls.TLSEnable(0); err == nil {
		t.Fatal("corrupt certificate pair must be reported")
	}
	_ = s.tls.TLSDisable()
}

func TestTLSCertDirIsPerDatabase(t *testing.T) {
	if got, want := tlsCertDir("/state/profiles/docker.db"), "/state/profiles/tls/docker"; got != want {
		t.Fatalf("tlsCertDir=%q, want %q", got, want)
	}
	if got := tlsCertDir("file::memory:?cache=shared"); !strings.Contains(got, "racg-tls-") {
		t.Fatalf("in-memory database dir=%q", got)
	}
}

func TestTLSPortConcurrentEnableDisableStatus(t *testing.T) {
	s := startTestServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for n := 0; n < 10; n++ {
				switch (i + n) % 3 {
				case 0:
					_, _ = s.tls.TLSEnable(0)
				case 1:
					s.tls.TLSDisable()
				default:
					_ = s.tls.TLSStatus()
				}
			}
		}(i)
	}
	wg.Wait()
	s.tls.Close()
	if st := s.TLSStatus(); st.Enabled {
		t.Fatalf("port still open after Close: %+v", st)
	}
}

func TestTLSDisableOverHTTPSStillAnswers(t *testing.T) {
	s := startTestServer(t)
	tok := openTestSession(t, s, "agent")
	st, err := s.tls.TLSEnable(0)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	// tls/disable sent through the HTTPS port itself must get its response.
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://127.0.0.1:%d/v1/tls/disable", st.Port), strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := pinnedClient(st.CertSHA256).Do(req)
	if err != nil {
		t.Fatalf("disable over HTTPS: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte(`"enabled":false`)) {
		t.Fatalf("disable over HTTPS: %d %s", resp.StatusCode, body)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(st.Port))
	deadline := time.Now().Add(3 * time.Second)
	for {
		if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err != nil {
			break
		} else {
			conn.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("HTTPS port %s still open after disable", addr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestTLSEnableWithBadPortKeepsCurrentListener(t *testing.T) {
	s := startTestServer(t)
	st, err := s.tls.TLSEnable(0)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if _, err := s.tls.TLSEnable(70000); err == nil {
		t.Fatal("port out of range accepted")
	}
	if got := s.TLSStatus(); !got.Enabled || got.Port != st.Port {
		t.Fatalf("listener lost after a failed enable: %+v", got)
	}
	resp, err := pinnedClient(st.CertSHA256).Get(fmt.Sprintf("https://127.0.0.1:%d/healthz", st.Port))
	if err != nil {
		t.Fatalf("pinned GET after failed enable: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}
