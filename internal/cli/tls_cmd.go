package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"

	"github.com/itolstov/racg/internal/httpapi"
)

// TLSCmd implements `racg tls`: on-demand HTTPS for a saved client profile.
// The server keeps serving plain HTTP; enable asks it, over the existing
// HTTP connection, to open one more port with HTTPS and a self-signed
// certificate, then pins that certificate in the profile.
type TLSCmd struct {
	stdout io.Writer
	stderr io.Writer
}

func NewTLSCmd(stdout, stderr io.Writer) *TLSCmd {
	return &TLSCmd{stdout: stdout, stderr: stderr}
}

// tlsProfile is the saved profile a tls subcommand works on.
type tlsProfile struct {
	name    string // sanitized profile name; empty means the RACG_CLIENT_CONFIG file
	display string
	cfg     clientConfig
}

func (c *TLSCmd) Run(args []string) int {
	if helpRequested(args) {
		fmt.Fprint(c.stdout, tlsUsage())
		return 0
	}
	if len(args) == 0 {
		fmt.Fprint(c.stderr, tlsUsage())
		return 2
	}
	rest := args[1:]
	switch args[0] {
	case "enable":
		return c.runEnable(rest)
	case "disable":
		return c.runDisable(rest)
	case "status":
		return c.runStatus(rest)
	default:
		fmt.Fprintf(c.stderr, "unknown racg tls subcommand %q\n", args[0])
		fmt.Fprint(c.stderr, tlsUsage())
		return 2
	}
}

// parse resolves --name like every other client command and loads that
// profile. ok is false after the error has been printed.
func (c *TLSCmd) parse(sub string, args []string, extra func(*flag.FlagSet)) (tlsProfile, bool) {
	flags := flag.NewFlagSet("racg tls "+sub, flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	name := flags.String("name", strings.TrimSpace(os.Getenv("RACG_CLIENT_NAME")), "client profile name")
	if extra != nil {
		extra(flags)
	}
	if err := flags.Parse(args); err != nil {
		return tlsProfile{}, false
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(c.stderr, "unexpected argument %q; a port is passed as --port\n", flags.Arg(0))
		return tlsProfile{}, false
	}
	var out tlsProfile
	out.name = resolveProfileName(*name)
	out.display = out.name
	if out.display == "" {
		out.display = strings.TrimSpace(os.Getenv("RACG_CLIENT_CONFIG"))
	}
	cfg, err := loadClientConfigForName(*name)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			err = fmt.Errorf("client profile not found (%v); run racg login first", err)
		case out.name == "" && out.display == "":
			err = errors.New("a saved client profile is required: pass --name or set RACG_CLIENT_NAME (racg login creates profiles)")
		}
		fmt.Fprintf(c.stderr, "%v\n", err)
		return out, false
	}
	out.cfg = cfg
	return out, true
}

func (c *TLSCmd) runEnable(args []string) int {
	var port int
	profile, ok := c.parse("enable", args, func(fs *flag.FlagSet) {
		fs.IntVar(&port, "port", 0, "HTTPS port to ask the server for; 0 = the port after the HTTP one")
	})
	if !ok {
		return 2
	}
	// Control calls go over plain HTTP: that port is always there and the
	// request carries nothing secret beyond the bearer token.
	client, err := newRACGClient(profile.cfg.Host, profile.cfg.Token, c.stderr)
	if err != nil {
		fmt.Fprintf(c.stderr, "%v\n", err)
		return 2
	}
	var st httpapi.TLSStatus
	if err := client.doJSON(http.MethodPost, "/v1/tls/enable", map[string]any{"port": port}, &st); err != nil {
		fmt.Fprintf(c.stderr, "tls enable failed: %v\n", tlsServerHint(err))
		return 1
	}
	if st.Port <= 0 || strings.TrimSpace(st.CertSHA256) == "" {
		fmt.Fprintln(c.stderr, "tls enable failed: server response has no port or cert_sha256")
		return 1
	}
	profile.cfg.TLSPort, profile.cfg.TLSSHA256 = st.Port, strings.TrimSpace(st.CertSHA256)
	if _, err := saveNamedClientConfig(profile.name, profile.cfg); err != nil {
		fmt.Fprintf(c.stderr, "profile save failed: %v\n", err)
		return 1
	}
	url, _ := tlsURL(profile.cfg.Host, st.Port)
	fmt.Fprintf(c.stdout, "tls: %s\ncert_sha256: %s\nprofile: %s\n", url, profile.cfg.TLSSHA256, profile.display)
	fmt.Fprintln(c.stdout, "all client commands of this profile now use HTTPS; racg tls disable returns it to HTTP")
	return 0
}

func (c *TLSCmd) runDisable(args []string) int {
	profile, ok := c.parse("disable", args, nil)
	if !ok {
		return 2
	}
	client, err := newRACGClient(profile.cfg.Host, profile.cfg.Token, c.stderr)
	if err != nil {
		fmt.Fprintf(c.stderr, "%v\n", err)
		return 2
	}
	var st httpapi.TLSStatus
	if err := client.doJSON(http.MethodPost, "/v1/tls/disable", map[string]any{}, &st); err != nil {
		fmt.Fprintf(c.stderr, "tls disable failed: %v\n", tlsServerHint(err))
		return 1
	}
	profile.cfg.TLSPort, profile.cfg.TLSSHA256 = 0, ""
	if _, err := saveNamedClientConfig(profile.name, profile.cfg); err != nil {
		fmt.Fprintf(c.stderr, "profile save failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(c.stdout, "tls: off\nprofile: %s\n", profile.display)
	return 0
}

func (c *TLSCmd) runStatus(args []string) int {
	profile, ok := c.parse("status", args, nil)
	if !ok {
		return 2
	}
	cfg := profile.cfg
	fmt.Fprintf(c.stdout, "profile: %s\nhost: %s\n", profile.display, cfg.Host)
	pinned := cfg.tls()
	if pinned != nil {
		url, _ := tlsURL(cfg.Host, pinned.Port)
		fmt.Fprintf(c.stdout, "tls: %s\ncert_sha256: %s\n", url, pinned.SHA256)
	} else {
		fmt.Fprintln(c.stdout, "tls: off")
	}

	client, err := newRACGClient(cfg.Host, cfg.Token, c.stderr)
	if err != nil {
		fmt.Fprintf(c.stderr, "%v\n", err)
		return 2
	}
	var st httpapi.TLSStatus
	if err := client.doJSON(http.MethodGet, "/v1/tls", nil, &st); err != nil {
		var statusErr *httpStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			fmt.Fprintf(c.stdout, "server_tls: %v\n", tlsServerHint(err))
		} else {
			fmt.Fprintf(c.stdout, "server_tls: unknown (%v)\n", err)
		}
		return 0
	}
	switch {
	case !st.Enabled && pinned != nil:
		fmt.Fprintln(c.stdout, "server_tls: disabled")
		fmt.Fprintln(c.stdout, "hint: the server was restarted; run racg tls enable again")
	case !st.Enabled:
		fmt.Fprintln(c.stdout, "server_tls: disabled (run racg tls enable to open the HTTPS port)")
	case pinned != nil && (pinned.Port != st.Port || !strings.EqualFold(pinned.SHA256, st.CertSHA256)):
		fmt.Fprintf(c.stdout, "server_tls: enabled on port %d\ncert_sha256: %s\n", st.Port, st.CertSHA256)
		fmt.Fprintln(c.stdout, "hint: the profile pins a different port or certificate; run racg tls enable again")
	default:
		fmt.Fprintf(c.stdout, "server_tls: enabled on port %d\ncert_sha256: %s\n", st.Port, st.CertSHA256)
	}
	return 0
}

// tlsServerHint explains the two ways a server can lack on-demand HTTPS; any
// other error is returned as is.
func tlsServerHint(err error) error {
	var statusErr *httpStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusNotFound {
		return err
	}
	if errorCodeIs([]byte(statusErr.Body), "TLS_UNAVAILABLE") {
		return errors.New("unavailable: this server runs headless (pipeline on a unix socket); on-demand HTTPS exists on interactive racg serve only")
	}
	return errors.New("unsupported: this racg on the server has no on-demand HTTPS (404); update racg on the server")
}

func tlsUsage() string {
	return `usage: racg tls <enable|disable|status> [--name PROFILE] [--port N]

On-demand HTTPS for a saved client profile. The server keeps serving plain
HTTP as before; enable asks the running server, over the existing HTTP
connection, to open one more port with HTTPS and a self-signed certificate,
then saves the port and the certificate fingerprint into the profile. After
that every command of that profile (run, file, request, config, session) goes
over HTTPS and verifies the server by that fingerprint. Other profiles and the
phone approver are untouched. Nothing is restarted and no server flag changes.

  enable [--port N]  open the HTTPS port (0 = the port after the HTTP one; a
                     busy port moves to the next free one) and pin it
  disable            ask the server to close the port and return the profile
                     to plain HTTP
  status             show the profile and server side, with a hint when they
                     disagree

After a server restart the HTTPS port is closed: run racg tls enable again.
Servers without this feature answer 404: update racg on the server.
The server has one HTTPS port shared by all agents of that server.

examples:
  export RACG_CLIENT_NAME=server
  racg tls enable
  racg tls enable --port 9000 --name prod
  racg tls status
  racg tls disable
`
}
