# RACG CLI Reference

## Auth

Log in with a pairing code shown by `racg serve`:

```bash
racg login --host server --pairing-code ABC123
export RACG_CLIENT_NAME=server
```

Login compares the client and server versions without contacting the internet. A mismatch warning recommends which side to update but does not block pairing.

Server update lifecycle:

```bash
racg update --check
racg update
sudo racg update --target /usr/local/bin/racg
```

`racg serve` performs one background release check with a three-second deadline, so offline startup is unaffected. The Server tab shows `↑` when an update is available. Its Update action verifies and replaces the binary without restarting the process or interrupting jobs. After installation, `↻` means a deliberate server restart is required.

Check saved auth:

```bash
racg session status
```

Client auth defaults to named profiles in `~/.config/racg/clients/`. `racg login` does not change global client state. If `--name` is omitted, RACG derives a profile name from the hostname only: `--host server:8777` saves profile `server`. Select it for the current shell:

```bash
export RACG_CLIENT_NAME=server
```

Use one explicit config path when needed:

```bash
RACG_CLIENT_CONFIG=/tmp/racg-client.json racg login --host server --pairing-code ABC123
```

Auth precedence is explicit `--host/--token`, then `--name` or `RACG_CLIENT_NAME`, then explicit `RACG_CLIENT_CONFIG`. Without one of those, client commands fail instead of reading global mutable state:

```bash
racg run --host http://127.0.0.1:8777 --token "$RACG_TOKEN" -- date
racg run --name prod -- date
RACG_CLIENT_NAME=prod racg session status
RACG_HOST=http://127.0.0.1:8777 RACG_TOKEN=... racg request logs <id> --live
```

### Expired session renewal

When an idle session expires, every client command that hits `401 SESSION_EXPIRED` creates one `session.renew` prompt and waits up to 10 minutes:

```text
session expired; asking the operator to extend it in RACG (up to 10 minutes)
```

The operator approves `Extend` in the TUI or on the phone. The CLI then prints `session extended; resuming` and repeats the original request with the same token. The session id does not change, so `ALLOW_SESSION` rules and `racg request list` stay valid.

- Do not run `racg login` while the renewal prompt is pending.
- `Deny` is final for that session. The CLI reports `session renewal was denied`; ask the operator for a new pairing code instead of retrying in a loop.
- A renewal prompt is never auto-approved and approving it never runs a command.
- Expired tokens stay renewable for 30 days.
- `racg session status` reports `EXPIRED` or `ENDED` without prompting. Use it for a
  diagnostic check; the next operational command triggers the prompt.

### HTTPS on demand

For networks that read plain HTTP and drop requests carrying secret-like content. The server keeps serving HTTP; the agent asks it for one HTTPS port:

```bash
export RACG_CLIENT_NAME=server
racg tls enable              # https://server:8778 by default (HTTP port + 1)
racg tls enable --port 9000  # a specific port; a busy one moves to the next free
racg tls status              # profile side and server side
racg tls disable             # close the port, return the profile to HTTP
```

- The enable request travels over the existing HTTP connection and carries only the bearer token. The server generates a self-signed certificate and stores it, so its fingerprint survives restarts.
- Afterwards every command of the profile uses `https://<host>:<port>` and verifies the server by the pinned fingerprint. Other profiles are untouched.
- The server has one HTTPS port shared by all agents of that server. Do not run `racg tls disable` or move the port with `--port` while other agents use it; keep the default port.
- After a server restart the port is closed: run `racg tls enable` again. `racg login` to the same server keeps the pin.
- `TLS_PIN_MISMATCH` means a different certificate: check the server, then enable again. Do not strip the pin to bypass it.
- `404` on enable: the server binary predates this feature, update it. `TLS_UNAVAILABLE`: headless pipeline, which has no HTTPS port.

## Run

Submit and wait:

```bash
racg run -- bash -lc 'date && uname -a'
```

Submit without waiting:

```bash
racg run --no-wait -- /bin/sh -c 'while true; do date; sleep 3; done'
```

Useful flags:

```text
--cwd <dir>              command working directory
--execution-timeout <d>  maximum remote process execution time
--timeout <seconds>      legacy execution-timeout alias
--no-wait                print request id and return immediately
--poll-interval <dur>    wait/tail polling interval
--wait-timeout <dur>     maximum local wait; does not cancel remote work
--status-interval <dur>  status heartbeat; 0 disables
--reconnect-timeout <d>  maximum time to restore observation
--script <file>          execute a local script through interpreter stdin
--script-stdin           read a script from local stdin
--interpreter <path>     interpreter for script modes; default /bin/bash
--stdin-file <file>      pass a local file as exact command stdin
--stdin                  pass local stdin as exact command stdin
```

Multiline scripts and exact stdin:

```bash
racg run --script ./maintenance.sh --interpreter /bin/bash
racg run --script-stdin <<'SCRIPT'
set -Eeuo pipefail
printf '%s\n' "$VARIABLE"
SCRIPT
racg run --stdin-file ./query.sql -- isql -database main.fdb
cat ./query.sql | racg run --stdin -- isql -database main.fdb
```

Input bytes are staged outside request JSON and no persistent remote file is created. The approval view includes size, SHA-256, and exact content. The hash verifies and audits the staged bytes; saved session/always rules match the approved argv scope regardless of stdin content.

Status transitions are written to stderr. Live output and the final report are written to stdout:

```text
status: <PENDING_APPROVAL|APPROVED|QUEUED|RUNNING|...>
waiting_for: <server approval|execution slot|remote process>

Request: <uuid>
Status: <terminal status>
Exit code: <n>
Output truncated: <yes|no>
```

## Wait And Resume

Attach to an existing request without creating a new request or repeating the operation:

```bash
racg request wait <id> --wait-timeout 30m
```

The command follows status changes and live output, retries temporary observation failures for `--reconnect-timeout`, and returns the remote process exit code. `--wait-timeout` is local only. If it expires, run the same command again; the remote request is not cancelled.

## Config Edits

Use `racg config set` for simple key updates in `env`, `json`, and `yaml` files. This creates a `conf.set` approval request; after human approval RACG parses the file, changes the key, validates the result, writes a backup by default, and atomically replaces the file.

```bash
racg config set /app/.env PORT 8080 --format env
racg config set /app/config.json server.debug true --format json --type bool
racg config set /app/values.yaml image.tag v1.2.3 --format yaml
racg config set /etc/netplan/60-static.yaml network '{"version":2}' --format yaml --type json --create
```

Supported `--type` values for `json`/`yaml` are:

```text
string
bool
int
float
null
json
```

Backups are enabled by default and are written next to the edited file:

```text
<file>.racg-backup-YYYYMMDDTHHMMSSZ
```

Useful flags:

```text
--format <env|json|yaml>  required format
--type <type>             value type, default string
--create                  create a missing file with mode 0600; parent directory must exist
--no-backup               disable backup only when explicitly requested
--backup-dir <dir>        write backup somewhere else
--no-wait                 print request id and return immediately
```

Prefer `racg config set` over generating Python, sed, jq, yq, or shell scripts for a single structured config key update. For arbitrary text edits, use `racg file read` and `racg file patch`.

Without `--create`, a missing config file is an error. With `--create`, RACG validates the complete content and atomically creates the file; no backup is written because there was no original. Do not create an intermediate empty file through `racg run`.

## Plain Text File Reads And Patches

Use `racg file read` and `racg file patch` for non-structured text files such as HAProxy configs, nginx configs, systemd unit files, and application-specific `.cfg` files.

Read a file:

```bash
racg file read /apps/haproxy/haproxy.cfg
racg file read /apps/haproxy/haproxy.cfg --max-bytes 65536
racg file read /apps/haproxy/haproxy.cfg --plain
racg file read /apps/haproxy/haproxy.cfg --unredacted
```

Line numbers are enabled by default for `file read` and are display-only. Pass `--plain` for exact text. Common secret forms are masked in displayed command and file output by default; `--unredacted` disables that presentation filter for `run`, `request wait/logs/tail`, and `file read`.

Patch a file with a unified diff:

```bash
racg file patch /apps/haproxy/haproxy.cfg --diff-file /tmp/haproxy.patch
racg file patch /apps/haproxy/haproxy.cfg --diff '@@ -1,2 +1,2 @@
 global
-    maxconn 2000
+    maxconn 4000
'
```

Underlying operations:

```text
racg file read   -> fs.read
racg file patch  -> fs.patch_unified
```

## Binary And Large File Transfers

Upload a local file to the server through approval:

```bash
racg file upload ./bundle.tar.gz /srv/releases/bundle.tar.gz
racg file upload ./private.key /etc/app/private.key --mode 0600
```

Download a server file through approval:

```bash
racg file download /var/log/app/archive.gz ./archive.gz
racg file download /var/log/app/archive.gz ./archive.gz --force
```

`upload` stages the bytes, then submits `fs.upload` with the destination path, size, SHA-256, and optional mode. It preserves an existing target's permissions or uses `0644` for a new file. `download` submits `fs.download`, waits for approval, streams the snapshot, verifies SHA-256, and atomically writes the local file. It refuses an existing local destination unless `--force` is passed. Transfer contents do not enter request JSON. The default server limit is 100 MiB; `racg serve --max-transfer-bytes N` changes it. Resume is not supported.

Underlying operations:

```text
racg file upload   -> fs.upload
racg file download -> fs.download
```

Do not use `racg config set --format yaml` for native configs like `haproxy.cfg`; they are plain text, not YAML. Always read the current file before generating a patch.

## Logs

Current live combined output while a request is running:

```bash
racg request logs <id> --live
```

Follow live combined output until terminal status:

```bash
racg request tail <id>
```

Final streams after request completion (add `--unredacted` only when exact raw output is required):

```bash
racg request logs <id> --stdout
racg request logs <id> --stderr
```

`--stdout` and `--stderr` require a finished request. If the server returns `REQUEST_NOT_FINISHED`, use `--live` or `tail`.

List the recent requests of the current session (newest first, any status;
`--status` and `--limit` refine it):

```bash
racg request list
racg request list --status FAILED --limit 5
```

The listing is scoped server-side to the calling token's session, so it never
shows other agents' requests.

Token visibility: tokens from the pairing flow carry the `agent` role — lists,
details, logs, files, events, and kill are limited server-side to the calling
token's own session. `racg session status` prints the role.

## Cancel

Cancel pending approval or stop a running command:

```bash
racg request cancel <id>
```

After cancel, verify status:

```bash
racg request logs <id> --live
```

For direct HTTP status checks, use:

```bash
curl -sS -H "Authorization: Bearer $TOKEN" "$HOST/v1/requests/<id>"
```
