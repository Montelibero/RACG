package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/itolstov/racg/internal/auth"
	"github.com/itolstov/racg/internal/config"
	"github.com/itolstov/racg/internal/rules"
	"github.com/itolstov/racg/internal/store"
)

type approverTestDevice struct {
	id         string
	priv       *ecdsa.PrivateKey
	pubDER     []byte
	pollPriv   *ecdsa.PrivateKey
	pollPubDER []byte
}

func newApproverTestDevice(t *testing.T, id string) *approverTestDevice {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &approverTestDevice{id: id, priv: priv, pubDER: pubDER}
}

// newApproverTestDeviceWithPoll mirrors the modern phone: a biometry-bound
// approval key plus a separate poll key for pending-list reads (item 9.6).
func newApproverTestDeviceWithPoll(t *testing.T, id string) *approverTestDevice {
	t.Helper()
	d := newApproverTestDevice(t, id)
	pollPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pollPubDER, err := x509.MarshalPKIXPublicKey(&pollPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	d.pollPriv = pollPriv
	d.pollPubDER = pollPubDER
	return d
}

// signingKeyForPoll returns the key that must sign polls for this device:
// the dedicated poll key when enrolled, otherwise the legacy approval key.
func (d *approverTestDevice) signingKeyForPoll() *ecdsa.PrivateKey {
	if d.pollPriv != nil {
		return d.pollPriv
	}
	return d.priv
}

func (d *approverTestDevice) sign(t *testing.T, message []byte) []byte {
	t.Helper()
	hash := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, d.priv, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func newApproverTestAPI(t *testing.T) (*API, *store.Store, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSession(ctx, store.Session{ID: "session", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tokens := auth.NewTokenManager(nil)
	token, _ := tokens.Issue("session", "client", time.Hour)
	called := make(chan struct{}, 4)
	api := New(config.Defaults(), WithStore(st), WithTokenManager(tokens), WithExecutor(decisionProbeRunner{called}))
	return api, st, token
}

func createPendingApproverRequest(t *testing.T, api *API, agentToken string) ApproverRequest {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/requests",
		strings.NewReader(`{"op":{"type":"cmd.run","payload":{"argv":["/bin/echo","hello"]}}}`))
	req.Header.Set("Authorization", "Bearer "+agentToken)
	rw := httptest.NewRecorder()
	api.Handler().ServeHTTP(rw, req)
	if rw.Code > 300 {
		t.Fatalf("request creation failed: %d %s", rw.Code, rw.Body.String())
	}
	pending := api.PendingForApprover()
	if len(pending) != 1 {
		t.Fatalf("pending count = %d, want 1", len(pending))
	}
	return pending[0]
}

func fetchApproverChallenge(t *testing.T, api *API) string {
	t.Helper()
	rw := httptest.NewRecorder()
	api.Handler().ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/v1/approver/challenge", nil))
	if rw.Code != http.StatusOK {
		t.Fatalf("challenge: %d %s", rw.Code, rw.Body.String())
	}
	var out struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Challenge
}

func (d *approverTestDevice) pairRequest(t *testing.T, api *API, serverID, tokenHex string) *http.Request {
	t.Helper()
	challenge := fetchApproverChallenge(t, api)
	pubHash := sha256.Sum256(d.pubDER)
	pollHex := ""
	var pollKey []byte
	if d.pollPubDER != nil {
		pollHash := sha256.Sum256(d.pollPubDER)
		pollHex = hex.EncodeToString(pollHash[:])
		pollKey = d.pollPubDER
	}
	message := approverMessage(approverPairingDomain, serverID, d.id, hex.EncodeToString(pubHash[:]), pollHex, challenge, tokenHex)
	body, err := json.Marshal(approverPairingRequest{
		DeviceID:      d.id,
		PublicKey:     d.pubDER,
		PollPublicKey: pollKey,
		TokenSHA256:   tokenHex,
		Challenge:     challenge,
		Signature:     d.sign(t, message),
	})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewRequest(http.MethodPost, "/v1/approver/pairing", strings.NewReader(string(body)))
}

func (d *approverTestDevice) pollRequest(t *testing.T, api *API, path string) *http.Request {
	t.Helper()
	challenge := fetchApproverChallenge(t, api)
	message := approverMessage(approverPollDomain, api.serverName, d.id, path, challenge)
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set(approverHeaderDevice, d.id)
	req.Header.Set(approverHeaderChallenge, challenge)
	req.Header.Set(approverHeaderSignature, base64.StdEncoding.EncodeToString(d.signWith(t, d.signingKeyForPoll(), message)))
	return req
}

// pollWithApprovalKey forces a legacy signature even for poll-key devices:
// the server must reject it once a dedicated poll key is enrolled.
func (d *approverTestDevice) pollWithApprovalKey(t *testing.T, api *API, path string) *http.Request {
	t.Helper()
	challenge := fetchApproverChallenge(t, api)
	message := approverMessage(approverPollDomain, api.serverName, d.id, path, challenge)
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set(approverHeaderDevice, d.id)
	req.Header.Set(approverHeaderChallenge, challenge)
	req.Header.Set(approverHeaderSignature, base64.StdEncoding.EncodeToString(d.signWith(t, d.priv, message)))
	return req
}

// adminRequest builds a device-signed administrative mutation (approval key)
// targeting the given endpoint path.
func (d *approverTestDevice) adminRequest(t *testing.T, api *API, action, targetID, path string) *http.Request {
	t.Helper()
	challenge := fetchApproverChallenge(t, api)
	message := approverMessage(approverAdminDomain, api.serverName, d.id, action, targetID, challenge)
	body, err := json.Marshal(approverAdminRequest{
		DeviceID:  d.id,
		Action:    action,
		TargetID:  targetID,
		Challenge: challenge,
		Signature: d.sign(t, message),
	})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
}

func (d *approverTestDevice) signWith(t *testing.T, key *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	hash := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func (d *approverTestDevice) decisionRequest(t *testing.T, api *API, serverID, requestID, opSHA256, decision string) *http.Request {
	t.Helper()
	challenge := fetchApproverChallenge(t, api)
	message := approverMessage(approverDecisionDomain, serverID, d.id, requestID, opSHA256, decision, challenge)
	body, err := json.Marshal(approverDecisionRequest{
		DeviceID:        d.id,
		RequestID:       requestID,
		Decision:        decision,
		OperationSHA256: opSHA256,
		Challenge:       challenge,
		Signature:       d.sign(t, message),
	})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewRequest(http.MethodPost, "/v1/approver/decision", strings.NewReader(string(body)))
}

func serveApprover(t *testing.T, api *API, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rw := httptest.NewRecorder()
	api.Handler().ServeHTTP(rw, r)
	return rw
}

func approverTokenHex(api *API) string {
	sum := sha256.Sum256(api.approverTokenBytes())
	return hex.EncodeToString(sum[:])
}

func TestApproverPairingPollDecisionFlow(t *testing.T) {
	api, st, agentToken := newApproverTestAPI(t)
	pending := createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDevice(t, "dev1")

	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}

	rw := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/requests"))
	if rw.Code != http.StatusOK {
		t.Fatalf("poll: %d %s", rw.Code, rw.Body.String())
	}
	var list struct {
		Requests []ApproverRequest `json:"requests"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Requests) != 1 || list.Requests[0].ID != pending.ID || list.Requests[0].OpSHA256 != pending.OpSHA256 {
		t.Fatalf("poll body: %s", rw.Body.String())
	}

	if rw := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/requests/"+pending.ID)); rw.Code != http.StatusOK {
		t.Fatalf("detail: %d %s", rw.Code, rw.Body.String())
	}

	if rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "ALLOW_ONCE")); rw.Code != http.StatusOK {
		t.Fatalf("decision: %d %s", rw.Code, rw.Body.String())
	}
	// The decision dispatches async execution that keeps writing to the
	// store after the handler returns; wait for it so TempDir cleanup
	// cannot race the executor goroutine.
	waitRequestTerminalForTest(t, api, agentToken, pending.ID)
	if left := api.PendingForApprover(); len(left) != 0 {
		t.Fatalf("request still pending after decision")
	}
	saved, err := st.GetDecision(context.Background(), pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Decision != "ALLOW_ONCE" || saved.DecisionSource != "approver:dev1" {
		t.Fatalf("saved decision: %+v", saved)
	}
}

func TestApproverPollKeyDevicePollsAndDecides(t *testing.T) {
	api, _, agentToken := newApproverTestAPI(t)
	pending := createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDeviceWithPoll(t, "devpoll")

	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}
	// Reads go through the dedicated poll key (item 9.6)...
	if rw := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/requests")); rw.Code != http.StatusOK {
		t.Fatalf("poll with poll key: %d %s", rw.Code, rw.Body.String())
	}
	// ...while the approval key is no longer accepted for polls.
	if rw := serveApprover(t, api, device.pollWithApprovalKey(t, api, "/v1/approver/requests")); rw.Code != http.StatusUnauthorized {
		t.Fatalf("poll with approval key: %d %s", rw.Code, rw.Body.String())
	}
	// Decisions remain approval-key-signed.
	if rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "ALLOW_ONCE")); rw.Code != http.StatusOK {
		t.Fatalf("decision: %d %s", rw.Code, rw.Body.String())
	}
	waitRequestTerminalForTest(t, api, agentToken, pending.ID)
	if left := api.PendingForApprover(); len(left) != 0 {
		t.Fatalf("request still pending after decision")
	}
}

func TestApproverEnrollmentTokenSingleUse(t *testing.T) {
	api, _, _ := newApproverTestAPI(t)
	device := newApproverTestDevice(t, "dev1")
	device2 := newApproverTestDevice(t, "dev2")
	tokenHex := approverTokenHex(api)

	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, tokenHex)); rw.Code != http.StatusOK {
		t.Fatalf("first pairing: %d %s", rw.Code, rw.Body.String())
	}
	// The same token cannot pair a second device: it burned with the first
	// successful pairing (item 8.2).
	if rw := serveApprover(t, api, device2.pairRequest(t, api, api.serverName, tokenHex)); rw.Code != http.StatusUnauthorized {
		t.Fatalf("second pairing with burned token: %d %s", rw.Code, rw.Body.String())
	}
	// A freshly minted token works again: that is exactly what
	// 'racg approver-setup' produces on demand.
	if rw := serveApprover(t, api, device2.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing with fresh token: %d %s", rw.Code, rw.Body.String())
	}
}

func TestApproverTransferEnrollmentFlow(t *testing.T) {
	api, _, _ := newApproverTestAPI(t)
	oldPhone := newApproverTestDevice(t, "dev-old")
	// The old phone must be enrolled before it can mint enrollment tokens.
	if rw := serveApprover(t, api, oldPhone.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("old phone pairing: %d %s", rw.Code, rw.Body.String())
	}

	// Unsigned enrollment minting must be rejected.
	if rw := serveApprover(t, api, httptest.NewRequest(http.MethodPost, "/v1/approver/enrollment", strings.NewReader(`{"device_id":"dev-old","action":"enrollment"}`))); rw.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned enrollment: %d %s", rw.Code, rw.Body.String())
	}
	// Wrong action must be rejected with a distinct error.
	if rw := serveApprover(t, api, oldPhone.adminRequest(t, api, "pairing_code", "", "/v1/approver/enrollment")); rw.Code != http.StatusBadRequest {
		t.Fatalf("wrong action: %d %s", rw.Code, rw.Body.String())
	}

	rw := serveApprover(t, api, oldPhone.adminRequest(t, api, "enrollment", "", "/v1/approver/enrollment"))
	if rw.Code != http.StatusOK {
		t.Fatalf("signed enrollment: %d %s", rw.Code, rw.Body.String())
	}
	var out struct {
		TokenB64  string `json:"token_b64"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(out.TokenB64)
	if err != nil || len(raw) == 0 {
		t.Fatalf("token_b64 invalid: %q err=%v", out.TokenB64, err)
	}
	if expires, err := time.Parse(time.RFC3339Nano, out.ExpiresAt); err != nil || expires.Before(time.Now()) {
		t.Fatalf("expires_at invalid: %q err=%v", out.ExpiresAt, err)
	}

	// The minted token pairs a new phone through the regular flow.
	sum := sha256.Sum256(raw)
	tokenHex := hex.EncodeToString(sum[:])
	newPhone := newApproverTestDevice(t, "dev-new")
	if rw := serveApprover(t, api, newPhone.pairRequest(t, api, api.serverName, tokenHex)); rw.Code != http.StatusOK {
		t.Fatalf("new phone pairing with minted token: %d %s", rw.Code, rw.Body.String())
	}
	// The old phone stays enrolled and operational after the transfer.
	if rw := serveApprover(t, api, oldPhone.pollRequest(t, api, "/v1/approver/devices")); rw.Code != http.StatusOK {
		t.Fatalf("old phone poll after transfer: %d %s", rw.Code, rw.Body.String())
	}
}

func TestApproverDeviceListAndRevocation(t *testing.T) {
	api, _, _ := newApproverTestAPI(t)
	device := newApproverTestDevice(t, "dev1")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}

	list := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/devices"))
	if list.Code != http.StatusOK {
		t.Fatalf("devices list: %d %s", list.Code, list.Body.String())
	}
	var devices struct {
		Devices []struct {
			DeviceID   string `json:"device_id"`
			Enabled    bool   `json:"enabled"`
			HasPollKey bool   `json:"has_poll_key"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &devices); err != nil {
		t.Fatal(err)
	}
	if len(devices.Devices) != 1 || devices.Devices[0].DeviceID != "dev1" || !devices.Devices[0].Enabled {
		t.Fatalf("devices body: %s", list.Body.String())
	}

	revokeBody, err := json.Marshal(approverAdminRequest{
		DeviceID:  "dev1",
		Action:    "devices.revoke",
		TargetID:  "dev1",
		Challenge: fetchApproverChallenge(t, api),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Unsigned revocation must be rejected.
	if rw := serveApprover(t, api, httptest.NewRequest(http.MethodPost, "/v1/approver/devices/revoke", strings.NewReader(string(revokeBody)))); rw.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned revoke: %d %s", rw.Code, rw.Body.String())
	}
	signed := device.adminRequest(t, api, "devices.revoke", "dev1", "/v1/approver/devices/revoke")
	if rw := serveApprover(t, api, signed); rw.Code != http.StatusOK {
		t.Fatalf("signed revoke: %d %s", rw.Code, rw.Body.String())
	}
	// A revoked device fails poll verification immediately.
	if rw := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/devices")); rw.Code != http.StatusUnauthorized {
		t.Fatalf("poll after revoke: %d %s", rw.Code, rw.Body.String())
	}
}

func TestAdminEndpointsRequireUnixSocket(t *testing.T) {
	api, _, _ := newApproverTestAPI(t)

	tcpReq := httptest.NewRequest(http.MethodPost, "/v1/admin/approver/enrollment", nil)
	tcpReq.RemoteAddr = "203.0.113.7:44444"
	if rw := serveApprover(t, api, tcpReq); rw.Code != http.StatusForbidden {
		t.Fatalf("tcp admin request: %d %s", rw.Code, rw.Body.String())
	}

	unixReq := httptest.NewRequest(http.MethodPost, "/v1/admin/approver/enrollment", nil)
	unixReq.RemoteAddr = "@12ab.cd34"
	rec := serveApprover(t, api, unixReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("unix admin request: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		ApproverTokenB64 string `json:"approver_token_b64"`
		ExpiresAt        string `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ApproverTokenB64 == "" || out.ExpiresAt == "" {
		t.Fatalf("enrollment body empty: %+v", out)
	}
}

func TestApproverChallengeIsSingleUse(t *testing.T) {
	api, _, agentToken := newApproverTestAPI(t)
	createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDevice(t, "dev1")

	// Pairing burns its challenge: an immediate replay is rejected.
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}
	replay := device.pollRequest(t, api, "/v1/approver/requests")
	first := serveApprover(t, api, replay)
	if first.Code != http.StatusOK {
		t.Fatalf("poll: %d %s", first.Code, first.Body.String())
	}
	// Same signed request replayed: challenge already consumed.
	if rw := serveApprover(t, api, replay); rw.Code != http.StatusUnauthorized {
		t.Fatalf("replayed poll: %d %s", rw.Code, rw.Body.String())
	}
}

func TestApproverUnenrolledAndForgedKeysRejected(t *testing.T) {
	api, _, agentToken := newApproverTestAPI(t)
	pending := createPendingApproverRequest(t, api, agentToken)
	enrolled := newApproverTestDevice(t, "dev1")
	foreign := newApproverTestDevice(t, "dev2")

	if rw := serveApprover(t, api, enrolled.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}

	// Unenrolled device cannot poll or decide.
	if rw := serveApprover(t, api, foreign.pollRequest(t, api, "/v1/approver/requests")); rw.Code != http.StatusUnauthorized {
		t.Fatalf("unenrolled poll: %d %s", rw.Code, rw.Body.String())
	}
	if rw := serveApprover(t, api, foreign.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "ALLOW_ONCE")); rw.Code != http.StatusUnauthorized {
		t.Fatalf("unenrolled decision: %d %s", rw.Code, rw.Body.String())
	}

	// Forged identity: foreign key signs a decision claiming to be dev1.
	challenge := fetchApproverChallenge(t, api)
	message := approverMessage(approverDecisionDomain, api.serverName, "dev1", pending.ID, pending.OpSHA256, "ALLOW_ONCE", challenge)
	body, err := json.Marshal(approverDecisionRequest{
		DeviceID:        "dev1",
		RequestID:       pending.ID,
		Decision:        "ALLOW_ONCE",
		OperationSHA256: pending.OpSHA256,
		Challenge:       challenge,
		Signature:       foreign.sign(t, message),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rw := serveApprover(t, api, httptest.NewRequest(http.MethodPost, "/v1/approver/decision", strings.NewReader(string(body)))); rw.Code != http.StatusUnauthorized {
		t.Fatalf("forged decision: %d %s", rw.Code, rw.Body.String())
	}
	if left := api.PendingForApprover(); len(left) != 1 {
		t.Fatalf("forged decision executed the request")
	}
}

func TestApproverRevokedDeviceRejectedUntilReEnabled(t *testing.T) {
	api, st, agentToken := newApproverTestAPI(t)
	pending := createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDevice(t, "dev1")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}

	if err := st.SetApproverDeviceEnabled(context.Background(), "dev1", false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if rw := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/requests")); rw.Code != http.StatusUnauthorized {
		t.Fatalf("revoked poll: %d %s", rw.Code, rw.Body.String())
	}
	if rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "ALLOW_ONCE")); rw.Code != http.StatusUnauthorized {
		t.Fatalf("revoked decision: %d %s", rw.Code, rw.Body.String())
	}

	if err := st.SetApproverDeviceEnabled(context.Background(), "dev1", true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "DENY")); rw.Code != http.StatusOK {
		t.Fatalf("re-enabled decision: %d %s", rw.Code, rw.Body.String())
	}
}

func TestApproverWrongServerRejected(t *testing.T) {
	api, _, agentToken := newApproverTestAPI(t)
	pending := createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDevice(t, "dev1")

	if rw := serveApprover(t, api, device.pairRequest(t, api, "some-other-server", approverTokenHex(api))); rw.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-server pairing: %d %s", rw.Code, rw.Body.String())
	}
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}
	if rw := serveApprover(t, api, device.decisionRequest(t, api, "some-other-server", pending.ID, pending.OpSHA256, "ALLOW_ONCE")); rw.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-server decision: %d %s", rw.Code, rw.Body.String())
	}
	if left := api.PendingForApprover(); len(left) != 1 {
		t.Fatalf("wrong-server decision executed the request")
	}
}

func TestApproverDecisionBindsExactOperation(t *testing.T) {
	api, _, agentToken := newApproverTestAPI(t)
	pending := createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDevice(t, "dev1")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}

	forgedDigest := hex.EncodeToString([]byte("00000000000000000000000000000000"))
	rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, forgedDigest, "ALLOW_ONCE"))
	if rw.Code != http.StatusBadRequest || !strings.Contains(rw.Body.String(), "OPERATION_MISMATCH") {
		t.Fatalf("digest mismatch: %d %s", rw.Code, rw.Body.String())
	}
	if left := api.PendingForApprover(); len(left) != 1 {
		t.Fatalf("mismatched decision executed the request")
	}
}

func TestApproverPairingRejectsWrongTokenAndUnsignedPolls(t *testing.T) {
	api, _, agentToken := newApproverTestAPI(t)
	createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDevice(t, "dev1")

	wrongToken := hex.EncodeToString([]byte("not-the-token"))
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, wrongToken)); rw.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token pairing: %d %s", rw.Code, rw.Body.String())
	}

	if rw := serveApprover(t, api, httptest.NewRequest(http.MethodGet, "/v1/approver/requests", nil)); rw.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned poll: %d %s", rw.Code, rw.Body.String())
	}
	// A valid pairing still works afterwards: the failed attempts must not
	// have burned the enrollment token.
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}
}

func TestApproverSecondDecisionAfterApprovalRejected(t *testing.T) {
	api, _, agentToken := newApproverTestAPI(t)
	pending := createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDevice(t, "dev1")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}

	if rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "ALLOW_ONCE")); rw.Code != http.StatusOK {
		t.Fatalf("first decision: %d %s", rw.Code, rw.Body.String())
	}
	waitRequestTerminalForTest(t, api, agentToken, pending.ID)
	rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "DENY"))
	if rw.Code != http.StatusNotFound || !strings.Contains(rw.Body.String(), "REQUEST_NOT_FOUND") {
		t.Fatalf("conflicting decision: %d %s", rw.Code, rw.Body.String())
	}
}

// stageStdinUpload writes a staged stdin upload directly into the transfer
// dir, mirroring what /v1/uploads produces for an agent session.
func stageStdinUpload(t *testing.T, api *API, id, sessionID, content string) {
	t.Helper()
	if err := os.MkdirAll(api.transferDir(), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	meta, err := json.Marshal(stagedUpload{UploadID: id, SessionID: sessionID, Size: int64(len(content)), SHA256: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		api.uploadDataPath(id): []byte(content),
		api.uploadMetaPath(id): meta,
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write staged file: %v", err)
		}
	}
}

func TestApproverStdinEndpointShowsScriptWhilePending(t *testing.T) {
	api, st, agentToken := newApproverTestAPI(t)
	device := newApproverTestDevice(t, "dev1")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}

	const uploadID = "11111111-1111-4111-8111-111111111111"
	const script = "echo hello\nrm -rf /tmp/old\n"
	stageStdinUpload(t, api, uploadID, "session", script)

	op, err := json.Marshal(rules.Op{Type: "cmd.run", Payload: json.RawMessage(`{"argv":["/bin/bash","-s"],"stdin_upload_id":"` + uploadID + `","stdin_size":` + fmt.Sprintf("%d", len(script)) + `}`)})
	if err != nil {
		t.Fatal(err)
	}
	api.reqs["req-stdin"] = requestRecord{ID: "req-stdin", Status: "PENDING_APPROVAL", SessionID: "session", ClientID: "client", Op: op}
	if err := st.InsertRequest(context.Background(), store.Request{
		ID: "req-stdin", SessionID: "session", ClientID: "client",
		Status: "PENDING_APPROVAL", OpJSON: string(op), RiskFlagsJSON: "[]", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("insert request: %v", err)
	}
	sum := sha256.Sum256(op)
	pending := ApproverRequest{ID: "req-stdin", Status: "PENDING_APPROVAL", Op: op, OpSHA256: hex.EncodeToString(sum[:])}

	rw := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/requests/req-stdin/stdin"))
	if rw.Code != http.StatusOK {
		t.Fatalf("stdin: %d %s", rw.Code, rw.Body.String())
	}
	var body struct {
		Stdin   string `json:"stdin"`
		Size    int64  `json:"size"`
		SHA256  string `json:"sha256"`
		Problem string `json:"problem"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Stdin != script || body.Size != int64(len(script)) || body.Problem != "" {
		t.Fatalf("stdin body: %+v", body)
	}

	// Unauthenticated reads stay rejected.
	raw := serveApprover(t, api, httptest.NewRequest(http.MethodGet, "/v1/approver/requests/req-stdin/stdin", nil))
	if raw.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned stdin read: %d", raw.Code)
	}

	// After the decision the request leaves PENDING_APPROVAL and the staged
	// upload is consumed: the endpoint reports the request as gone.
	if rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "ALLOW_ONCE")); rw.Code != http.StatusOK {
		t.Fatalf("decision: %d %s", rw.Code, rw.Body.String())
	}
	waitRequestTerminalForTest(t, api, agentToken, pending.ID)
	rw = serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/requests/req-stdin/stdin"))
	if rw.Code != http.StatusNotFound {
		t.Fatalf("stdin after decision: %d %s", rw.Code, rw.Body.String())
	}
}

func TestApproverStdinEndpointWithoutStagedStdin(t *testing.T) {
	api, _, agentToken := newApproverTestAPI(t)
	device := newApproverTestDevice(t, "dev1")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}
	pending := createPendingApproverRequest(t, api, agentToken)

	rw := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/requests/"+pending.ID+"/stdin"))
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "no staged stdin") {
		t.Fatalf("plain request stdin: %d %s", rw.Code, rw.Body.String())
	}
}

func TestApproverHistoryIncludesExecutionResult(t *testing.T) {
	api, st, agentToken := newApproverTestAPI(t)
	pending := createPendingApproverRequest(t, api, agentToken)
	device := newApproverTestDevice(t, "dev1")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}
	if rw := serveApprover(t, api, device.decisionRequest(t, api, api.serverName, pending.ID, pending.OpSHA256, "ALLOW_ONCE")); rw.Code != http.StatusOK {
		t.Fatalf("decision: %d %s", rw.Code, rw.Body.String())
	}
	waitRequestTerminalForTest(t, api, agentToken, pending.ID)

	if err := st.InsertExecution(context.Background(), store.Execution{
		RequestID: pending.ID, StartedAt: time.Now(), FinishedAt: time.Now(),
		DurationMs: 120, ExitCode: 2, Status: "FAILED",
		Stdout: "partial output\n", Stderr: "boom: permission denied\n",
		StdoutSHA256: strings.Repeat("b", 64), StderrSHA256: strings.Repeat("c", 64),
	}); err != nil {
		t.Fatalf("insert execution: %v", err)
	}

	rw := serveApprover(t, api, device.pollRequest(t, api, "/v1/approver/history"))
	if rw.Code != http.StatusOK {
		t.Fatalf("history: %d %s", rw.Code, rw.Body.String())
	}
	var body struct {
		History []struct {
			RequestID string `json:"request_id"`
			Result    *struct {
				Status   string `json:"status"`
				ExitCode *int   `json:"exit_code"`
				Stdout   string `json:"stdout"`
				Stderr   string `json:"stderr"`
			} `json:"result"`
		} `json:"history"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, entry := range body.History {
		if entry.RequestID != pending.ID || entry.Result == nil {
			continue
		}
		if entry.Result.Status != "FAILED" || entry.Result.ExitCode == nil || *entry.Result.ExitCode != 2 {
			t.Fatalf("result status/exit: %+v", entry.Result)
		}
		if entry.Result.Stdout != "partial output\n" || entry.Result.Stderr != "boom: permission denied\n" {
			t.Fatalf("result streams: %+v", entry.Result)
		}
		return
	}
	t.Fatalf("history has no result for %s: %s", pending.ID, rw.Body.String())
}

func TestApproverDecisionExtendsSessionRenewal(t *testing.T) {
	api, st, _ := newApproverTestAPI(t)
	expired, _ := api.tokens.Issue("session", "client", time.Millisecond)
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := api.tokens.Verify(expired); err == auth.ErrSessionExpired {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("token did not expire")
		}
		time.Sleep(time.Millisecond)
	}

	rw := serveRenew(t, api, http.MethodPost, "/v1/session/renew", expired, nil)
	if rw.Code != http.StatusOK {
		t.Fatalf("renew: %d %s", rw.Code, rw.Body.String())
	}
	var created struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rw.Body.Bytes(), &created)

	var renewal ApproverRequest
	for _, p := range api.PendingForApprover() {
		if p.ID == created.RequestID {
			renewal = p
		}
	}
	if renewal.ID == "" {
		t.Fatalf("renewal is missing from the approver pending list")
	}

	device := newApproverTestDevice(t, "dev-renew")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}
	rw = serveApprover(t, api, device.decisionRequest(t, api, api.serverName, renewal.ID, renewal.OpSHA256, "ALLOW_ONCE"))
	if rw.Code != http.StatusOK {
		t.Fatalf("approver extend: %d %s", rw.Code, rw.Body.String())
	}
	if rw := serveRenew(t, api, http.MethodGet, "/v1/session/me", expired, nil); rw.Code != http.StatusOK {
		t.Fatalf("token after approver extend: %d %s", rw.Code, rw.Body.String())
	}
	request, err := st.GetRequest(context.Background(), renewal.ID)
	if err != nil || request.Status != "APPROVED" {
		t.Fatalf("request after approver extend=%+v err=%v", request, err)
	}
}

func TestApproverSessionExtendWorksForExpiredAndRejectsEnded(t *testing.T) {
	api, _, _ := newApproverTestAPI(t)
	expired, _ := api.tokens.Issue("session", "client", time.Millisecond)
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := api.tokens.Verify(expired); err == auth.ErrSessionExpired {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("token did not expire")
		}
		time.Sleep(time.Millisecond)
	}

	device := newApproverTestDevice(t, "dev-admin")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}

	rw := serveApprover(t, api, device.adminRequest(t, api, "sessions.extend", "session", "/v1/approver/sessions/extend"))
	if rw.Code != http.StatusOK {
		t.Fatalf("extend expired: %d %s", rw.Code, rw.Body.String())
	}
	if rw := serveRenew(t, api, http.MethodGet, "/v1/session/me", expired, nil); rw.Code != http.StatusOK {
		t.Fatalf("token after phone extend: %d %s", rw.Code, rw.Body.String())
	}

	rw = serveApprover(t, api, device.adminRequest(t, api, "sessions.revoke", "session", "/v1/approver/sessions/revoke"))
	if rw.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rw.Code, rw.Body.String())
	}
	rw = serveApprover(t, api, device.adminRequest(t, api, "sessions.extend", "session", "/v1/approver/sessions/extend"))
	if rw.Code != http.StatusConflict || !strings.Contains(rw.Body.String(), "SESSION_ENDED") {
		t.Fatalf("extend ended: %d %s", rw.Code, rw.Body.String())
	}
}

func TestApproverDecisionDeniesSessionRenewal(t *testing.T) {
	api, st, _ := newApproverTestAPI(t)
	expired, _ := api.tokens.Issue("session", "client", time.Millisecond)
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := api.tokens.Verify(expired); err == auth.ErrSessionExpired {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("token did not expire")
		}
		time.Sleep(time.Millisecond)
	}

	rw := serveRenew(t, api, http.MethodPost, "/v1/session/renew", expired, nil)
	if rw.Code != http.StatusOK {
		t.Fatalf("renew: %d %s", rw.Code, rw.Body.String())
	}
	var created struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rw.Body.Bytes(), &created)
	var renewal ApproverRequest
	for _, p := range api.PendingForApprover() {
		if p.ID == created.RequestID {
			renewal = p
		}
	}
	if renewal.ID == "" {
		t.Fatalf("renewal is missing from the approver pending list")
	}

	device := newApproverTestDevice(t, "dev-deny-renew")
	if rw := serveApprover(t, api, device.pairRequest(t, api, api.serverName, approverTokenHex(api))); rw.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rw.Code, rw.Body.String())
	}
	rw = serveApprover(t, api, device.decisionRequest(t, api, api.serverName, renewal.ID, renewal.OpSHA256, "DENY"))
	if rw.Code != http.StatusOK {
		t.Fatalf("approver deny: %d %s", rw.Code, rw.Body.String())
	}
	request, err := st.GetRequest(context.Background(), renewal.ID)
	if err != nil || request.Status != "DENIED" {
		t.Fatalf("request after deny=%+v err=%v", request, err)
	}
	if rw := serveRenew(t, api, http.MethodGet, "/v1/session/me", expired, nil); rw.Code != http.StatusForbidden || !strings.Contains(rw.Body.String(), "SESSION_ENDED") {
		t.Fatalf("ended auth status=%d body=%s", rw.Code, rw.Body.String())
	}
}
