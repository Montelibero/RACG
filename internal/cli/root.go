package cli

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/itolstov/racg/internal/config"
	"github.com/itolstov/racg/internal/version"
)

type Root struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

func NewRoot(stdout, stderr io.Writer) *Root {
	return NewRootWithInput(os.Stdin, stdout, stderr)
}

func NewRootWithInput(stdin io.Reader, stdout, stderr io.Writer) *Root {
	return &Root{stdin: stdin, stdout: stdout, stderr: stderr}
}

// Run executes the CLI and returns an exit code.
func (r *Root) Run(args []string) int {
	fs := flag.NewFlagSet("racg", flag.ContinueOnError)
	fs.SetOutput(r.stderr)

	showVersion := fs.Bool("version", false, "print version")
	fs.BoolVar(showVersion, "v", false, "print version")
	showHelp := fs.Bool("help", false, "print help")
	fs.BoolVar(showHelp, "h", false, "print help")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showHelp {
		fmt.Fprintln(r.stdout, usage())
		return 0
	}
	if *showVersion {
		fmt.Fprintln(r.stdout, version.Version)
		return 0
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(r.stderr, usage())
		return 2
	}

	switch rest[0] {
	case "serve":
		return NewServeCmd(r.stdout, r.stderr).Run(rest[1:])
	case "remote-approver":
		return NewRemoteApproverCmd(r.stdout, r.stderr).Run(rest[1:])
	case "approver-devices":
		return NewApproverDevicesCmd(r.stdout, r.stderr, config.Defaults().DBPath).Run(rest[1:])
	case "approver-setup":
		return NewApproverSetupCmd(r.stdout, r.stderr).Run(rest[1:])
	case "pairing-code":
		return NewPairingCodeCmd(r.stdout, r.stderr).Run(rest[1:])
	case "login":
		return NewAuthCmd(r.stdout, r.stderr).RunLogin(rest[1:])
	case "logout":
		return NewAuthCmd(r.stdout, r.stderr).RunLogout(rest[1:])
	case "use":
		return NewAuthCmd(r.stdout, r.stderr).RunUse(rest[1:])
	case "session":
		return NewAuthCmd(r.stdout, r.stderr).RunSession(rest[1:])
	case "run":
		return NewRequestCmdWithInput(r.stdin, r.stdout, r.stderr).RunRun(rest[1:])
	case "request":
		return NewRequestCmd(r.stdout, r.stderr).Run(rest[1:])
	case "rules":
		return NewRulesCmd(r.stdout, r.stderr, config.Defaults().DBPath).Run(rest[1:])
	case "sessions":
		return NewSessionsCmd(r.stdout, r.stderr, config.Defaults().DBPath).Run(rest[1:])
	case "update":
		return NewUpdateCmd(r.stdout, r.stderr).Run(rest[1:])
	case "config":
		return NewConfigCmd(r.stdout, r.stderr).Run(rest[1:])
	case "file":
		return NewFileCmd(r.stdout, r.stderr).Run(rest[1:])
	case "tls":
		return NewTLSCmd(r.stdout, r.stderr).Run(rest[1:])
	default:
		fmt.Fprintln(r.stderr, usage())
		return 2
	}
}

func usage() string {
	return `usage: racg [--version] <command>

commands:
  serve      start the server: interactive TUI, or --headless privileged pipeline on --socket
  remote-approver
             unprivileged public facade; the only public port, proxies to the pipeline socket
  approver-devices
             list, enable, or revoke enrolled remote approver devices
  approver-setup
             mint a one-time approver enrollment QR and print it to this terminal
  pairing-code
             mint a fresh agent pairing code without restarting the server
  login      save client auth from a pairing code
  logout     remove saved client auth
  session    inspect saved/current session
  run        submit cmd.run and wait by default
  request    list recent session requests, wait, cancel, tail, or read logs
  file       read, patch, upload, or download files through approval
  config     set env/json/yaml config keys through approval
  tls        on-demand HTTPS for a saved client profile: enable, disable, status
  rules      list, enable/disable/delete, and install presets
  sessions   inspect persisted audit sessions
  update     update racg from GitHub Releases

approval:
  Manual approval and denial are local to the server TUI.
  Agent tokens cannot approve or deny requests over HTTP (403 REMOTE_DECISION_DISABLED).
  Existing authorized rules may still auto-approve matching requests.
  Manual decisions are applied only after their audit transaction is saved.
  DECISION_PERSISTENCE_FAILED leaves an existing request pending: review its ID in TUI, do not resubmit.

quick start:
  sudo racg serve -listen-addr 127.0.0.1 -port 8777
  sudo racg serve --profile docker -listen-addr 127.0.0.1 -port 8777
  sudo racg serve --headless --socket /run/racg/pipeline.sock
  racg remote-approver --listen 0.0.0.0:8777 --socket /run/racg/pipeline.sock
  racg serve --approver-setup-out /tmp/approver-qr.png --public-url http://server:8777
  racg approver-setup --public-url http://server:8777
  racg pairing-code
  racg login --host server --pairing-code ABC123
  export RACG_CLIENT_NAME=server

common commands:
  racg run -- bash -lc 'date && uname -a'
  racg run --name prod -- bash -lc 'date && uname -a'
  racg run --execution-timeout 2m -- bash -lc 'date && uname -a'
  racg run --script ./maintenance.sh --interpreter /bin/bash
  racg run --script-stdin
  racg run --stdin-file ./query.sql -- isql -database main.fdb
  racg run --unredacted -- printenv
  racg run --no-wait -- /bin/sh -c 'while true; do date; sleep 3; done'
  racg request wait <id> --status-interval 30s --reconnect-timeout 5m
  racg request logs <id> --live
  racg request tail <id>
  racg request logs <id> --stdout --unredacted
  racg request cancel <id>
  racg request list
  racg request list --status FAILED --limit 5

updates and version compatibility:
  racg update --check
  racg update
  sudo racg update --target /usr/local/bin/racg
  racg serve checks once for updates in the background with a 3-second limit.
  Offline startup is not blocked. Server ↑ means an update is available;
  Server ↻ means the binary was updated and the running server needs a restart.
  TUI Update replaces the binary after confirmation but never restarts the server.
  racg login compares client and server versions without contacting GitHub.
  Version mismatch warnings are recommendations and never block login.

file helpers:
  racg file read /path/file.txt
  racg file read /path/file.txt --max-bytes 65536
  racg file read /path/file.txt --plain --unredacted
  racg file patch /path/file.txt --diff-file /tmp/change.patch
  racg file patch /path/file.txt --diff '@@ -1 +1 @@...'
  racg file upload ./local.bin /srv/remote.bin
  racg file upload ./secret.bin /srv/secret.bin --mode 0600
  racg file download /srv/remote.bin ./local.bin
  racg file download /srv/remote.bin ./local.bin --force

https on demand (networks that inspect plain HTTP):
  racg tls enable [--port N] [--name PROFILE]
  racg tls status
  racg tls disable
  The server always serves HTTP; enable asks it to open one HTTPS port with a
  self-signed certificate and pins that certificate in the client profile.
  Every later command of that profile uses HTTPS; other profiles are untouched.
  After a server restart the HTTPS port is closed: run racg tls enable again.

config helpers:
  racg config set /app/.env PORT 8080 --format env
  racg config set values.yaml image.tag v1.2.3 --format yaml
  racg config set config.json server.debug true --format json --type bool
  racg config set /etc/netplan/60-static.yaml network '{"version":2}' --format yaml --type json --create

auth:
  an expired idle session asks the TUI/phone to extend it and retries the
  original operation automatically; the same session id keeps ALLOW_SESSION
  rules and request history. Deny is final: pair a new client.
  racg session status reports EXPIRED or ENDED without prompting.
  most client commands accept --name, --host and --token, or use
  RACG_CLIENT_NAME/RACG_HOST/RACG_TOKEN.
  client profiles are stored in ~/.config/racg/clients/.
  login --host server saves profile "server"; --name overrides the profile name.
  without --name, RACG_CLIENT_NAME, or --host+--token, client commands fail
  instead of reading global mutable state.
  server rules/history are stored in ~/.local/state/racg/racg.db by default;
  use serve --profile <name> for separate server rule/history sets.
`
}
