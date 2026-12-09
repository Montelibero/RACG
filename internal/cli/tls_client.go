package cli

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// errTLSPinMismatch fails the handshake when the server certificate is not
// the one pinned in the client profile. It never falls back to plain HTTP.
var errTLSPinMismatch = errors.New("TLS_PIN_MISMATCH")

// newRACGClientFor builds the client for an endpoint. When the profile pins
// an HTTPS port, every request goes to https://<host>:<port> and the server
// certificate is verified by fingerprint instead of by a CA.
func newRACGClientFor(ep clientEndpoint, notice ...io.Writer) (*racgClient, error) {
	client, err := newRACGClient(ep.Host, ep.Token, notice...)
	if err != nil || ep.TLS == nil {
		return client, err
	}
	if err := client.useTLS(*ep.TLS); err != nil {
		return nil, err
	}
	return client, nil
}

func (c *racgClient) useTLS(pinned clientTLS) error {
	transport, err := pinnedTransport(pinned.SHA256)
	if err != nil {
		return err
	}
	base, err := tlsURL(c.baseURL, pinned.Port)
	if err != nil {
		return err
	}
	c.tlsURL = base
	c.baseURL = base
	c.http = &http.Client{Timeout: 30 * time.Second, Transport: transport}
	return nil
}

// tlsURL turns the profile's plain HTTP base URL into the pinned HTTPS one:
// same host, other port.
func tlsURL(baseURL string, port int) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("cannot derive an HTTPS URL from %q", baseURL)
	}
	u.Scheme = "https"
	u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
	return u.String(), nil
}

// pinnedTransport trusts exactly one certificate, by the SHA-256 of its DER
// form (what `openssl x509 -fingerprint -sha256` prints). The server runs a
// self-signed certificate, so chain verification is replaced by the pin.
func pinnedTransport(sha256hex string) (*http.Transport, error) {
	sum, err := hex.DecodeString(strings.TrimSpace(sha256hex))
	if err != nil || len(sum) != sha256.Size {
		return nil, fmt.Errorf("invalid TLS certificate fingerprint %q: want 64 hex characters", sha256hex)
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// The self-signed server certificate is trusted by the
		// fingerprint checked in VerifyConnection, not by a CA;
		// VerifyConnection runs even with chain verification off.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server presented no TLS certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(got[:], sum) != 1 {
				return fmt.Errorf("%w: server presented %s, profile pins %s",
					errTLSPinMismatch, hex.EncodeToString(got[:]), strings.ToLower(strings.TrimSpace(sha256hex)))
			}
			return nil
		},
	}
	// Start from the default transport so dial and TLS handshake timeouts,
	// keep-alives and HTTPS_PROXY behave as on the plain HTTP port.
	transport := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	transport.TLSClientConfig = cfg
	return transport, nil
}

// transportError adds the next step to connection failures on the pinned
// HTTPS port; a certificate mismatch is reported as TLS_PIN_MISMATCH.
func (c *racgClient) transportError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errTLSPinMismatch) {
		return fmt.Errorf("%w; the server certificate changed: check the server, then run racg tls enable again", err)
	}
	if c.tlsURL != "" && errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("HTTPS port %s is closed (the server was restarted?); run racg tls enable again: %w", c.tlsURL, err)
	}
	return err
}
