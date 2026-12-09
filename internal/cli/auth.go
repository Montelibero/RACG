package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/itolstov/racg/internal/version"
)

type AuthCmd struct {
	stdout io.Writer
	stderr io.Writer
}

func NewAuthCmd(stdout, stderr io.Writer) *AuthCmd {
	return &AuthCmd{stdout: stdout, stderr: stderr}
}

func (c *AuthCmd) RunLogin(args []string) int {
	if helpRequested(args) {
		fmt.Fprint(c.stdout, loginUsage())
		return 0
	}
	fs := flag.NewFlagSet("racg login", flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	host := fs.String("host", envOrDefault("RACG_HOST", "http://127.0.0.1:8777"), "RACG server URL")
	pairingCode := fs.String("pairing-code", "", "pairing code from racg serve TUI")
	clientID := fs.String("client-id", envOrDefault("RACG_CLIENT_ID", "racg-cli"), "client id")
	name := fs.String("name", strings.TrimSpace(os.Getenv("RACG_CLIENT_NAME")), "client profile name; defaults to host-derived name")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	code := strings.TrimSpace(*pairingCode)
	if code == "" {
		fmt.Fprint(c.stderr, "pairing code: ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			fmt.Fprintf(c.stderr, "failed to read pairing code: %v\n", err)
			return 1
		}
		code = strings.TrimSpace(line)
	}
	if code == "" {
		fmt.Fprintln(c.stderr, "pairing code is required")
		return 2
	}

	h := normalizeClientHost(*host)
	if h == "" {
		fmt.Fprintln(c.stderr, "host is required")
		return 2
	}
	resp, err := openSession(h, strings.TrimSpace(*clientID), code)
	if err != nil {
		fmt.Fprintf(c.stderr, "login failed: %v\n", err)
		return 1
	}
	profile := sanitizeClientProfileName(*name)
	if profile == "" {
		profile = autoClientProfileName(h)
	}
	saved := clientConfig{
		Host:      h,
		Token:     resp.SessionToken,
		SessionID: resp.SessionID,
		ClientID:  strings.TrimSpace(*clientID),
		ExpiresAt: resp.ExpiresAt,
	}
	// Re-login to the same server keeps its pinned HTTPS port. The existing
	// profile is looked up by the name it is saved under (host-derived when
	// --name is omitted), or by the explicit RACG_CLIENT_CONFIG file.
	if old, oldErr := loadProfileForLogin(profile); oldErr == nil && normalizeClientHost(old.Host) == h {
		saved.TLSPort, saved.TLSSHA256 = old.TLSPort, old.TLSSHA256
	}
	configPath, err := saveNamedClientConfig(profile, saved)
	if err != nil {
		fmt.Fprintf(c.stderr, "config save failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(c.stdout, "logged_in=true\nprofile: %s\nhost: %s\nsession_id: %s\nexpires_at: %s\nconfig_path: %s\n", profile, h, resp.SessionID, resp.ExpiresAt, configPath)
	if saved.tls() != nil {
		if u, urlErr := tlsURL(h, saved.TLSPort); urlErr == nil {
			fmt.Fprintf(c.stdout, "tls: %s\n", u)
		}
	}
	fmt.Fprintf(c.stdout, "hint: export RACG_CLIENT_NAME=%s\n", profile)
	fmt.Fprintf(c.stdout, "hint: or pass --name %s per command\n", profile)
	printVersionCompatibilityWarning(c.stderr, resp.ServerVersion)
	return 0
}

func loginUsage() string {
	return `usage: racg login --host SERVER --pairing-code CODE [--name PROFILE] [--client-id ID]

Opens a server session and stores its token in a named client profile. Without
--name, the profile name is derived from the host after removing scheme and port.

options:
  --host SERVER       RACG server URL; a scheme is optional
  --pairing-code CODE pairing code shown by racg serve
  --name PROFILE      client profile name; defaults to the host-derived name
  --client-id ID      audit client id; defaults to racg-cli

examples:
  racg login --host server --pairing-code ABC123
  racg login --name prod --host https://server:8777 --pairing-code ABC123

The login response compares the embedded client and server versions using only
the RACG connection. It never contacts GitHub. A version mismatch or an older
server without server_version prints a recommendation but never blocks login.

An expired idle session is renewed by the next operational command through a
TUI/phone Extend prompt; racg session status only reports EXPIRED or ENDED. Use login
for a new client or after a denied renewal.

Logging in again to the same server keeps the HTTPS port pinned by racg tls enable
in that profile; the pairing itself always goes over plain HTTP.
`
}

func helpRequested(args []string) bool {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			return true
		}
	}
	return false
}

func (c *AuthCmd) RunLogout(args []string) int {
	fs := flag.NewFlagSet("racg logout", flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := removeClientConfig(); err != nil {
		fmt.Fprintf(c.stderr, "logout failed: %v\n", err)
		return 1
	}
	fmt.Fprintln(c.stdout, "logged_out=true")
	return 0
}

func (c *AuthCmd) RunSession(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(c.stderr, "usage: racg session <status>")
		return 2
	}
	switch args[0] {
	case "status":
		return c.runSessionStatus(args[1:])
	default:
		fmt.Fprintln(c.stderr, "usage: racg session <status>")
		return 2
	}
}

func (c *AuthCmd) RunUse(args []string) int {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		fmt.Fprintln(c.stderr, "usage: racg use <profile_name>")
		return 2
	}
	name := sanitizeClientProfileName(args[0])
	fmt.Fprintln(c.stderr, "racg use is disabled because it changes global client state.")
	fmt.Fprintf(c.stderr, "Use this shell instead: export RACG_CLIENT_NAME=%s\n", name)
	fmt.Fprintf(c.stderr, "Or pass it per command: racg run --name %s -- <cmd>\n", name)
	return 2
}

func (c *AuthCmd) runSessionStatus(args []string) int {
	fs := flag.NewFlagSet("racg session status", flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	fs.Usage = func() {
		fmt.Fprintln(c.stderr, "usage: racg session status [--name PROFILE] [--host URL] [--token TOKEN]")
		fmt.Fprintln(c.stderr, "Reports ACTIVE, EXPIRED, or ENDED without prompting for extension.")
		fmt.Fprintln(c.stderr, "EXPIRED is extended by the next operational command; ENDED requires a new pairing code.")
		fs.PrintDefaults()
	}
	host := fs.String("host", strings.TrimSpace(os.Getenv("RACG_HOST")), "RACG server URL")
	token := fs.String("token", strings.TrimSpace(os.Getenv("RACG_TOKEN")), "session bearer token")
	name := fs.String("name", strings.TrimSpace(os.Getenv("RACG_CLIENT_NAME")), "client profile name")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	endpoint, err := resolveClientEndpoint(*host, *token, *name)
	if err != nil {
		fmt.Fprintf(c.stderr, "%v\n", err)
		return 2
	}
	h := endpoint.Host
	client, err := newRACGClientFor(endpoint, c.stderr)
	if err != nil {
		fmt.Fprintf(c.stderr, "%v\n", err)
		return 2
	}
	me, err := client.sessionMeNoRenew()
	tlsLine := "tls: off\n"
	if client.tlsURL != "" {
		tlsLine = "tls: " + client.tlsURL + "\n"
	}
	if err != nil {
		var statusErr *httpStatusError
		if errors.As(err, &statusErr) && errorCodeIs([]byte(statusErr.Body), "SESSION_EXPIRED") {
			fmt.Fprintf(c.stdout, "host: %s\n"+tlsLine+"status: EXPIRED\nhint: the next operational command asks the operator to extend this session\n", h)
			return 0
		}
		if errors.Is(err, errSessionEnded) || (errors.As(err, &statusErr) && errorCodeIs([]byte(statusErr.Body), "SESSION_ENDED")) {
			fmt.Fprintf(c.stdout, "host: %s\n"+tlsLine+"status: ENDED\nhint: this session was denied or revoked; run racg login with a new pairing code\n", h)
			return 0
		}
		fmt.Fprintf(c.stderr, "session status failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(c.stdout, "host: %s\n"+tlsLine+"session_id: %s\nclient_id: %s\nrole: %s\nexpires_at: %s\nprivilege_mode: %s\n", h, me.SessionID, me.ClientID, me.Role, me.ExpiresAt, me.PrivilegeMode)
	return 0
}

type sessionOpenResp struct {
	SessionID     string `json:"session_id"`
	SessionToken  string `json:"session_token"`
	ExpiresAt     string `json:"expires_at"`
	ServerVersion string `json:"server_version"`
}

func printVersionCompatibilityWarning(w io.Writer, serverVersion string) {
	serverVersion = strings.TrimSpace(serverVersion)
	if serverVersion == "" {
		fmt.Fprintln(w, "warning: server version is unavailable; the server may be outdated")
		return
	}
	switch version.Compare(serverVersion, version.Version) {
	case -1:
		fmt.Fprintf(w, "warning: server RACG %s is older than client RACG %s; update RACG on the server\n", serverVersion, version.Version)
	case 1:
		fmt.Fprintf(w, "warning: client RACG %s is older than server RACG %s; run racg update\n", version.Version, serverVersion)
	}
}

func openSession(host string, clientID string, pairingCode string) (sessionOpenResp, error) {
	body, err := json.Marshal(map[string]string{
		"client_id":    clientID,
		"pairing_code": pairingCode,
	})
	if err != nil {
		return sessionOpenResp{}, err
	}
	req, err := http.NewRequest(http.MethodPost, host+"/v1/session/open", bytes.NewReader(body))
	if err != nil {
		return sessionOpenResp{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return sessionOpenResp{}, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return sessionOpenResp{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return sessionOpenResp{}, fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	var out sessionOpenResp
	if err := json.Unmarshal(respBody, &out); err != nil {
		return sessionOpenResp{}, err
	}
	if out.SessionToken == "" {
		return sessionOpenResp{}, fmt.Errorf("server response missing session_token")
	}
	return out, nil
}
