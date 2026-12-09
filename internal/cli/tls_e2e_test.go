package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/itolstov/racg/internal/config"
	"github.com/itolstov/racg/internal/server"
)

// TestTLSEnableAgainstRealServer drives the real server through the real CLI:
// login over HTTP, enable, every later command over the pinned HTTPS port,
// then a restart closes the port and enable opens it again with the same
// certificate.
func TestTLSEnableAgainstRealServer(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "racg.db")
	// start boots a real interactive server on an ephemeral port; the returned
	// stop function waits for Run to return, so the HTTPS port is really closed.
	start := func() (*server.Server, func()) {
		t.Helper()
		cfg := config.Defaults()
		cfg.DBPath = dbPath
		cfg.ListenAddr = "127.0.0.1"
		cfg.Port = 0
		s, err := server.New(cfg)
		if err != nil {
			t.Fatalf("server: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		errCh := make(chan error, 1)
		go func() { errCh <- s.Run(ctx, ready) }()
		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("server did not start")
		}
		var once sync.Once
		stop := func() {
			once.Do(func() {
				cancel()
				select {
				case <-errCh:
				case <-time.After(5 * time.Second):
					t.Error("server did not stop")
				}
			})
		}
		t.Cleanup(stop)
		return s, stop
	}

	s, stop := start()
	t.Setenv("RACG_CLIENT_CONFIG", filepath.Join(t.TempDir(), "client.json"))
	t.Setenv("RACG_CLIENT_NAME", "")

	code, out, errOut := runCLI(t, "login", "--host", "http://"+s.Addr(), "--pairing-code", s.PairingCode())
	if code != 0 {
		t.Fatalf("login code=%d stderr=%s stdout=%s", code, errOut, out)
	}

	code, out, errOut = runCLI(t, "tls", "enable")
	if code != 0 {
		t.Fatalf("tls enable code=%d stderr=%s", code, errOut)
	}
	st := s.TLSStatus()
	if !st.Enabled || st.Port <= 0 {
		t.Fatalf("server TLS status=%+v", st)
	}
	httpsURL := "https://127.0.0.1:" + strconv.Itoa(st.Port)
	if !strings.Contains(out, "tls: "+httpsURL+"\n") || !strings.Contains(out, "cert_sha256: "+st.CertSHA256+"\n") {
		t.Fatalf("tls enable stdout=%q", out)
	}

	code, out, errOut = runCLI(t, "session", "status")
	if code != 0 {
		t.Fatalf("session status code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "tls: "+httpsURL+"\n") || !strings.Contains(out, "session_id: ") {
		t.Fatalf("session status stdout=%q", out)
	}
	code, out, errOut = runCLI(t, "tls", "status")
	if code != 0 || !strings.Contains(out, "server_tls: enabled on port "+strconv.Itoa(st.Port)+"\n") {
		t.Fatalf("tls status code=%d stdout=%q stderr=%s", code, out, errOut)
	}

	// Streaming upload (client timeout disabled) over the pinned HTTPS port.
	local := filepath.Join(t.TempDir(), "bundle.bin")
	if err := os.WriteFile(local, []byte("payload over https"), 0o600); err != nil {
		t.Fatalf("write local: %v", err)
	}
	code, out, errOut = runCLI(t, "file", "upload", "--no-wait", local, "/tmp/racg-e2e-upload.bin")
	if code != 0 {
		t.Fatalf("file upload code=%d stdout=%q stderr=%s", code, out, errOut)
	}
	requestID := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "request_id: ") {
			requestID = strings.TrimPrefix(line, "request_id: ")
		}
	}
	if requestID == "" {
		t.Fatalf("file upload stdout=%q", out)
	}
	code, out, errOut = runCLI(t, "request", "cancel", requestID)
	if code != 0 {
		t.Fatalf("request cancel code=%d stdout=%q stderr=%s", code, out, errOut)
	}

	// Restart: Run's shutdown closes the HTTPS port, the certificate stays.
	stop()
	if _, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(st.Port), time.Second); err == nil {
		t.Fatalf("HTTPS port %d still open after the server stopped", st.Port)
	}

	s3, _ := start()
	// The ephemeral plain port changes between runs; point the profile at
	// the new one, as a fixed port would in production.
	cfg := loadTestProfile(t)
	cfg.Host = "http://" + s3.Addr()
	if err := saveClientConfig(cfg); err != nil {
		t.Fatalf("save profile: %v", err)
	}

	code, out, errOut = runCLI(t, "session", "status")
	if code == 0 || !strings.Contains(errOut, "is closed") || !strings.Contains(errOut, "racg tls enable") {
		t.Fatalf("status with closed port: code=%d stderr=%q", code, errOut)
	}
	code, out, errOut = runCLI(t, "tls", "enable")
	if code != 0 {
		t.Fatalf("tls enable after restart code=%d stderr=%s", code, errOut)
	}
	after := s3.TLSStatus()
	if !after.Enabled || after.CertSHA256 != st.CertSHA256 {
		t.Fatalf("after restart=%+v, want fingerprint %s", after, st.CertSHA256)
	}
	code, out, errOut = runCLI(t, "session", "status")
	if code != 0 || !strings.Contains(out, "tls: https://127.0.0.1:"+strconv.Itoa(after.Port)+"\n") {
		t.Fatalf("session status after re-enable: code=%d stdout=%q stderr=%s", code, out, errOut)
	}
}
