package tui

import (
	"fmt"
	"strings"
)

// PairingCopyText is what the Server tab "Copy" button shows. It starts with
// the same identification block the console prints (serverInfoText) so the
// copied text is self-describing, then lists the pairing code once and a
// ready-to-run login command for it.
func PairingCopyText(cfg ServeUIConfig, code string) string {
	var b strings.Builder
	b.WriteString(serverInfoText(cfg))
	fmt.Fprintf(&b, "pairing_code=%s\n", code)
	if endpoint := serverEndpoint(cfg.Hostname, cfg.Listen); endpoint != "" {
		fmt.Fprintf(&b, "racg login --host %s --pairing-code %s\n", endpoint, code)
	}
	return b.String()
}
