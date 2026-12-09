package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itolstov/racg/internal/config"
	"github.com/itolstov/racg/internal/httpapi"
)

// tlsPort is the on-demand HTTPS listener of an interactive server. It serves
// the same handler as the plain HTTP port, so every route, token and stream
// behaves identically over TLS. Nothing listens until Enable is called, and a
// restart leaves it closed until an agent asks again. The self-signed
// certificate is generated once and stored next to the database, so its
// fingerprint stays stable across restarts.
type tlsPort struct {
	handler     func() http.Handler
	listenAddr  string
	defaultPort func() int
	certDir     string
	certName    string

	mu   sync.Mutex
	ln   net.Listener
	srv  *http.Server
	port int // port actually bound
	// requested is the port the last enable asked for (0 = default): asking
	// again for it is idempotent even when a busy port moved the listener.
	requested int
	cert      tls.Certificate
	sha256    string
}

func newTLSPort(cfg config.Config, handler func() http.Handler, defaultPort func() int, hostname string) *tlsPort {
	return &tlsPort{
		handler:     handler,
		listenAddr:  cfg.ListenAddr,
		defaultPort: defaultPort,
		certDir:     tlsCertDir(cfg.DBPath),
		certName:    tlsCertName(cfg, hostname),
	}
}

// tlsCertDir keeps the certificate in a directory of its own beside the
// database, named after the database file: server profiles share one parent
// directory, and each server must keep a certificate of its own. An in-memory
// database (tests) falls back to a private directory under the temp dir.
func tlsCertDir(dbPath string) string {
	dbPath = filepath.Clean(strings.TrimSpace(dbPath))
	if dbPath == "" || dbPath == "." || dbPath == ":memory:" || strings.HasPrefix(dbPath, "file:") {
		return filepath.Join(os.TempDir(), fmt.Sprintf("racg-tls-%d", os.Getuid()))
	}
	name := strings.TrimSuffix(filepath.Base(dbPath), filepath.Ext(dbPath))
	return filepath.Join(filepath.Dir(dbPath), "tls", name)
}

func tlsCertName(cfg config.Config, hostname string) string {
	if name := strings.TrimSpace(cfg.ServerID); name != "" && net.ParseIP(name) == nil {
		return name
	}
	return hostname
}

// Enable opens the HTTPS listener. port 0 means the default (plain port + 1);
// a busy port moves to the next free one, which the returned status reports.
// A listener that is already open stays open until the new one is bound, so
// a failed request never leaves the server without HTTPS.
func (t *tlsPort) TLSEnable(port int) (httpapi.TLSStatus, error) {
	requested := port
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.ensureCertLocked(); err != nil {
		return httpapi.TLSStatus{}, err
	}
	if t.ln != nil && (port <= 0 || port == t.requested || port == t.port) {
		return t.statusLocked(), nil
	}
	if port <= 0 {
		port = t.defaultPort()
	}
	if port > 65535 {
		return httpapi.TLSStatus{}, fmt.Errorf("TLS port %d is out of range", port)
	}
	ln, actual, err := t.listen(port)
	if err != nil {
		return httpapi.TLSStatus{}, err
	}
	srv := t.newServer()
	if old := t.closeLocked(); old != nil {
		shutdownInBackground(old)
	}
	t.ln, t.srv, t.port, t.requested = ln, srv, actual, requested
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	return t.statusLocked(), nil
}

// newServer serves the shared handler over TLS, HTTP/1.1 only, exactly like
// the plain port: live logs and streamed transfers keep their behavior.
func (t *tlsPort) newServer() *http.Server {
	return &http.Server{
		Handler:           t.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{t.cert},
		},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
}

func shutdownInBackground(srv *http.Server) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
	}()
}

// Disable closes the HTTPS listener; the plain HTTP port is untouched.
func (t *tlsPort) TLSDisable() httpapi.TLSStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	if srv := t.closeLocked(); srv != nil {
		shutdownInBackground(srv)
	}
	return t.statusLocked()
}

func (t *tlsPort) TLSStatus() httpapi.TLSStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statusLocked()
}

// Close releases the listener on server shutdown and waits for its handlers
// to finish, so nothing touches the store after Run returns; nil-safe.
func (t *tlsPort) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	srv := t.closeLocked()
	t.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
	}
}

func (t *tlsPort) statusLocked() httpapi.TLSStatus {
	return httpapi.TLSStatus{
		Enabled:    t.ln != nil,
		Port:       t.port,
		CertSHA256: t.sha256,
	}
}

// closeLocked releases the port at once and hands the HTTP server back for
// the caller to drain outside the lock, so the lock is never held while
// connections finish and a request that arrived over HTTPS (for example
// tls/disable itself) still gets its response before the server closes.
func (t *tlsPort) closeLocked() *http.Server {
	ln, srv := t.ln, t.srv
	t.ln, t.srv, t.port, t.requested = nil, nil, 0, 0
	if ln != nil {
		_ = ln.Close()
	}
	return srv
}

// listen tries the requested port, then the nine ports after it, then lets
// the kernel pick one; the listener and the port actually bound are returned.
func (t *tlsPort) listen(port int) (net.Listener, int, error) {
	candidates := []int{port}
	for p := port + 1; p > port && p <= port+9 && p <= 65535; p++ {
		candidates = append(candidates, p)
	}
	candidates = append(candidates, 0)
	var lastErr error
	for _, p := range candidates {
		ln, err := net.Listen("tcp", net.JoinHostPort(t.listenAddr, strconv.Itoa(p)))
		if err != nil {
			lastErr = err
			continue
		}
		actual := p
		if addr, ok := ln.Addr().(*net.TCPAddr); ok {
			actual = addr.Port
		}
		return ln, actual, nil
	}
	return nil, 0, fmt.Errorf("no free TLS port near %d: %w", port, lastErr)
}

// ensureCertLocked loads the persisted certificate or creates it on first use.
// A half-written pair (one file missing) is recreated; only real I/O errors
// are reported. Files are written atomically so a crash never leaves a pair
// that does not match.
func (t *tlsPort) ensureCertLocked() error {
	if len(t.cert.Certificate) > 0 {
		return nil
	}
	certPath := filepath.Join(t.certDir, "tls.crt")
	keyPath := filepath.Join(t.certDir, "tls.key")
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	switch {
	case errors.Is(certErr, fs.ErrNotExist) || errors.Is(keyErr, fs.ErrNotExist):
		// create below
	case certErr != nil:
		return fmt.Errorf("read TLS certificate: %w", certErr)
	case keyErr != nil:
		return fmt.Errorf("read TLS key: %w", keyErr)
	default:
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return fmt.Errorf("TLS certificate in %s: %w", t.certDir, err)
		}
		t.cert, t.sha256 = pair, certificateFingerprint(pair.Certificate[0])
		return nil
	}
	pair, certPEM, keyPEM, sum, err := t.generateCert()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(t.certDir, 0o700); err != nil {
		return fmt.Errorf("TLS certificate dir: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write TLS key: %w", err)
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write TLS certificate: %w", err)
	}
	t.cert, t.sha256 = pair, sum
	return nil
}

// writeFileAtomic writes to a temporary file in the same directory and renames
// it over path, so readers never see a partial file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// certificateFingerprint is the lowercase hex SHA-256 of the DER certificate,
// the value `openssl x509 -fingerprint -sha256` prints.
func certificateFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// generateCert issues a self-signed ECDSA server certificate valid for ten
// years; clients trust it by fingerprint, never by CA.
func (t *tlsPort) generateCert() (tls.Certificate, []byte, []byte, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, nil, "", err
	}
	host := strings.TrimSpace(t.certName)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, name := range []string{host, t.listenAddr} {
		if name == "" || name == "0.0.0.0" || name == "::" {
			continue
		}
		if ip := net.ParseIP(name); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, name)
		}
	}
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"), net.ParseIP("::1"))
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, nil, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, nil, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, "", err
	}
	return pair, certPEM, keyPEM, certificateFingerprint(der), nil
}
