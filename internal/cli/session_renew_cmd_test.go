package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientRenewsExpiredSessionAndRetries(t *testing.T) {
	var renewed atomic.Bool
	var polls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/requests/req-1":
			if !renewed.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED","message":"session expired"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"request_id":"req-1","status":"SUCCEEDED"}`))
		case "/v1/session/renew":
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer tok" {
				t.Fatalf("renew request=%s auth=%q", r.Method, r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		case "/v1/session/renewal/renew-1":
			if polls.Add(1) < 2 {
				_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
				return
			}
			renewed.Store(true)
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"APPROVED"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	var notice bytes.Buffer
	client, err := newRACGClient(ts.URL, "tok", &notice)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	client.renewPoll = time.Millisecond
	rec, err := client.getRequest("req-1")
	if err != nil {
		t.Fatalf("get request: %v", err)
	}
	if rec.Status != "SUCCEEDED" {
		t.Fatalf("status=%q", rec.Status)
	}
	if !strings.Contains(notice.String(), "session expired") || !strings.Contains(notice.String(), "session extended") {
		t.Fatalf("notice=%q", notice.String())
	}
}

func TestClientRenewalDeniedIsTerminal(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/requests/req-1":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED"}}`))
		case "/v1/session/renew":
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		case "/v1/session/renewal/renew-1":
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"DENIED"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	client, err := newRACGClient(ts.URL, "tok", &bytes.Buffer{})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if _, err := client.getRequest("req-1"); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected denial, got %v", err)
	}
}

func TestClientRenewalNotRenewableTellsUserToPair(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/requests/req-1":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED"}}`))
		case "/v1/session/renew":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"UNAUTHORIZED"}}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	client, err := newRACGClient(ts.URL, "tok", &bytes.Buffer{})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if _, err := client.getRequest("req-1"); err == nil || !strings.Contains(err.Error(), "pairing code") {
		t.Fatalf("expected pairing-code hint, got %v", err)
	}
}

func TestPendingOpForRenewalOnlyForRequestCreate(t *testing.T) {
	if got := pendingOpForRenewal(http.MethodGet, "/v1/requests/req-1", nil); got != nil {
		t.Fatalf("GET must not attach an operation: %s", got)
	}
	body := map[string]any{"op": map[string]any{"type": "cmd.run", "payload": map[string]any{"argv": []string{"true"}}}}
	got := pendingOpForRenewal(http.MethodPost, "/v1/requests", body)
	if !strings.Contains(string(got), `"cmd.run"`) {
		t.Fatalf("pending op=%s", got)
	}
}

func TestClientUnknownSessionTellsUserToPair(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"UNAUTHORIZED","message":"unknown token"}}`))
	}))
	defer ts.Close()

	client, err := newRACGClient(ts.URL, "tok", &bytes.Buffer{})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if _, err := client.getRequest("req-1"); err == nil || !strings.Contains(err.Error(), "pairing code") {
		t.Fatalf("expected pairing-code hint, got %v", err)
	}
}

func TestCLIRunHelpExplainsSessionRenewal(t *testing.T) {
	var out, errOut bytes.Buffer
	_ = NewRoot(&out, &errOut).Run([]string{"run", "--help"})
	for _, want := range []string{
		"expired idle session creates a TUI/phone Extend prompt",
		"Deny is final",
	} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("run help missing %q:\n%s", want, errOut.String())
		}
	}
}

func TestStageUploadRenewsExpiredSessionAndRetries(t *testing.T) {
	var uploads atomic.Int32
	var renewed atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/uploads":
			upload := uploads.Add(1)
			if !renewed.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED"}}`))
				return
			}
			if upload != 2 {
				t.Errorf("upload attempt=%d want 2", upload)
			}
			body, _ := io.ReadAll(r.Body)
			if string(body) != "data" {
				t.Errorf("retried upload body=%q", body)
			}
			_, _ = w.Write([]byte(`{"upload_id":"upload-1","size":4,"sha256":"sum"}`))
		case "/v1/session/renew":
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		case "/v1/session/renewal/renew-1":
			renewed.Store(true)
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"APPROVED"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	var notice bytes.Buffer
	client, err := newRACGClient(ts.URL, "tok", &notice)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	out, err := client.stageUpload(bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatalf("stage upload: %v", err)
	}
	if out.UploadID != "upload-1" || uploads.Load() != 2 {
		t.Fatalf("out=%+v uploads=%d", out, uploads.Load())
	}
	if !strings.Contains(notice.String(), "session extended") {
		t.Fatalf("notice=%q", notice.String())
	}
}

func TestClientRenewPassesPendingOperationAndRetriesCreate(t *testing.T) {
	var renewed atomic.Bool
	var sawPendingOp atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/requests":
			if !renewed.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED"}}`))
				return
			}
			var body struct {
				Op struct {
					Type string `json:"type"`
				} `json:"op"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Op.Type != "cmd.run" {
				t.Errorf("retried body op=%q err=%v", body.Op.Type, err)
			}
			_, _ = w.Write([]byte(`{"request_id":"req-1","status":"PENDING_APPROVAL"}`))
		case "/v1/session/renew":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"pending_op"`) && strings.Contains(string(body), `"cmd.run"`) {
				sawPendingOp.Store(true)
			}
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		case "/v1/session/renewal/renew-1":
			renewed.Store(true)
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"APPROVED"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	client, err := newRACGClient(ts.URL, "tok", &bytes.Buffer{})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	client.renewPoll = time.Millisecond
	out, err := client.createRequest(map[string]any{
		"op": map[string]any{"type": "cmd.run", "payload": map[string]any{"argv": []string{"true"}}},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if out.RequestID != "req-1" || !sawPendingOp.Load() {
		t.Fatalf("out=%+v pending_op=%v", out, sawPendingOp.Load())
	}
}

func TestDownloadRequestFileRenewsExpiredSession(t *testing.T) {
	data := []byte("download-data")
	sum := sha256.Sum256(data)
	var renewed atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/requests/req-1/file":
			if !renewed.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED"}}`))
				return
			}
			w.Header().Set("X-RACG-SHA256", hex.EncodeToString(sum[:]))
			w.Header().Set("X-RACG-Mode", "0600")
			_, _ = w.Write(data)
		case "/v1/session/renew":
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		case "/v1/session/renewal/renew-1":
			renewed.Store(true)
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"APPROVED"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	client, err := newRACGClient(ts.URL, "tok", &bytes.Buffer{})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	client.renewPoll = time.Millisecond
	dest := filepath.Join(t.TempDir(), "out.bin")
	out, err := client.downloadRequestFile("req-1", dest, false)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if out.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha=%q", out.SHA256)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("downloaded=%q err=%v", got, err)
	}
}

type readerOnly struct{ io.Reader }

func TestStageUploadNonSeekableSessionExpiredFailsFast(t *testing.T) {
	var renewCalls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/uploads":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED"}}`))
		case "/v1/session/renew":
			renewCalls.Add(1)
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	client, err := newRACGClient(ts.URL, "tok", &bytes.Buffer{})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	_, err = client.stageUpload(readerOnly{Reader: bytes.NewReader([]byte("data"))})
	if err == nil || !strings.Contains(err.Error(), "cannot be retried") {
		t.Fatalf("expected fail-fast, got %v", err)
	}
	if renewCalls.Load() != 0 {
		t.Fatalf("renew must not be requested for a non-seekable stream")
	}
}

func TestSessionStatusReportsExpiredWithoutRenewal(t *testing.T) {
	var renewCalls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/session/me":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED"}}`))
		case "/v1/session/renew":
			renewCalls.Add(1)
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	var out, errOut bytes.Buffer
	code := NewRoot(&out, &errOut).Run([]string{"session", "status", "--host", ts.URL, "--token", "tok"})
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "status: EXPIRED") {
		t.Fatalf("stdout=%q", out.String())
	}
	if renewCalls.Load() != 0 {
		t.Fatalf("session status must not create a renewal")
	}
}

func TestSessionStatusAfterDenyReportsEnded(t *testing.T) {
	var renewCalls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/session/me":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"SESSION_ENDED"}}`))
		case "/v1/session/renew":
			renewCalls.Add(1)
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	var out, errOut bytes.Buffer
	code := NewRoot(&out, &errOut).Run([]string{"session", "status", "--host", ts.URL, "--token", "tok"})
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "status: ENDED") {
		t.Fatalf("stdout=%q", out.String())
	}
	if renewCalls.Load() != 0 {
		t.Fatalf("ended session must not create a renewal")
	}
}

func TestSessionStatusHelpExplainsRenewalStates(t *testing.T) {
	var out, errOut bytes.Buffer
	_ = NewRoot(&out, &errOut).Run([]string{"session", "status", "--help"})
	for _, want := range []string{
		"Reports ACTIVE, EXPIRED, or ENDED without prompting",
		"EXPIRED is extended by the next operational command",
		"ENDED requires a new pairing code",
	} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("session status help missing %q:\n%s", want, errOut.String())
		}
	}
}

func TestTextLogRequestRenewsExpiredSession(t *testing.T) {
	var renewed atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/requests/req-1/logs/stdout":
			if !renewed.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"SESSION_EXPIRED"}}`))
				return
			}
			_, _ = w.Write([]byte("log text"))
		case "/v1/session/renew":
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"PENDING_APPROVAL"}`))
		case "/v1/session/renewal/renew-1":
			renewed.Store(true)
			_, _ = w.Write([]byte(`{"request_id":"renew-1","status":"APPROVED"}`))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	client, err := newRACGClient(ts.URL, "tok", &bytes.Buffer{})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	client.renewPoll = time.Millisecond
	text, err := client.getRequestLog("req-1", "stdout")
	if err != nil {
		t.Fatalf("logs: %v", err)
	}
	if text != "log text" {
		t.Fatalf("text=%q", text)
	}
}
