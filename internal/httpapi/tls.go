package httpapi

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/itolstov/racg/internal/auth"
)

// TLSStatus is the state of the on-demand HTTPS port: the same API as the
// plain HTTP port, served over TLS with a self-signed certificate that agents
// pin by cert_sha256.
type TLSStatus struct {
	Enabled    bool   `json:"enabled"`
	Port       int    `json:"port"`
	CertSHA256 string `json:"cert_sha256,omitempty"`
}

// TLSController is implemented by the interactive server. It opens an HTTPS
// port on demand with the same handler as the plain port. The headless
// pipeline has no controller and answers TLS_UNAVAILABLE.
type TLSController interface {
	TLSEnable(port int) (TLSStatus, error)
	TLSDisable() TLSStatus
	TLSStatus() TLSStatus
}

// WithTLSController wires the on-demand HTTPS port into /v1/tls*.
func WithTLSController(c TLSController) Option {
	return func(a *API) { a.tls = c }
}

func (a *API) registerTLSRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/tls", a.withAuth(a.handleTLSStatus))
	mux.HandleFunc("/v1/tls/enable", a.withAuth(a.handleTLSEnable))
	mux.HandleFunc("/v1/tls/disable", a.withAuth(a.handleTLSDisable))
}

// tlsInfo is the public summary embedded in /v1/info.
func (a *API) tlsInfo() map[string]any {
	if a.tls == nil {
		return map[string]any{"available": false}
	}
	st := a.tls.TLSStatus()
	return map[string]any{
		"available":   true,
		"enabled":     st.Enabled,
		"port":        st.Port,
		"cert_sha256": st.CertSHA256,
	}
}

func (a *API) handleTLSStatus(w http.ResponseWriter, r *http.Request, _ auth.Claims) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
		return
	}
	if a.tls == nil {
		writeTLSUnavailable(w)
		return
	}
	writeJSON(w, http.StatusOK, a.tls.TLSStatus())
}

// handleTLSEnable opens the HTTPS port. {"port": N} is optional; 0 or omitted
// means the port after the plain one, and a busy port moves to the next free
// one, which the response reports.
func (a *API) handleTLSEnable(w http.ResponseWriter, r *http.Request, _ auth.Claims) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
		return
	}
	if a.tls == nil {
		writeTLSUnavailable(w)
		return
	}
	var input struct {
		Port int `json:"port"`
	}
	if r.Body != nil {
		if err := decodeJSON(io.LimitReader(r.Body, 64*1024), &input); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be JSON like {\"port\": 8778} with no unknown fields", "")
			return
		}
	}
	if input.Port < 0 || input.Port > 65535 {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("port must be between 0 and 65535, got %d", input.Port), "")
		return
	}
	st, err := a.tls.TLSEnable(input.Port)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TLS_ENABLE_FAILED", err.Error(), "")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (a *API) handleTLSDisable(w http.ResponseWriter, r *http.Request, _ auth.Claims) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "", "")
		return
	}
	if a.tls == nil {
		writeTLSUnavailable(w)
		return
	}
	writeJSON(w, http.StatusOK, a.tls.TLSDisable())
}

func writeTLSUnavailable(w http.ResponseWriter) {
	writeError(w, http.StatusNotFound, "TLS_UNAVAILABLE",
		"this server exposes no HTTPS port; on-demand TLS is available on interactive racg serve, not on the headless pipeline", "")
}
