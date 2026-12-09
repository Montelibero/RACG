package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

type clientConfig struct {
	Host      string `json:"host"`
	Token     string `json:"token"`
	SessionID string `json:"session_id,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`

	// TLSPort/TLSSHA256 are set by `racg tls enable`: every command of this
	// profile then uses https://<host>:<TLSPort> and pins the server
	// certificate by TLSSHA256 instead of trusting a CA.
	TLSPort   int    `json:"tls_port,omitempty"`
	TLSSHA256 string `json:"tls_sha256,omitempty"`
}

// clientTLS is the pinned HTTPS endpoint of a saved profile.
type clientTLS struct {
	Port   int
	SHA256 string
}

func (c clientConfig) tls() *clientTLS {
	sha := strings.TrimSpace(c.TLSSHA256)
	if c.TLSPort <= 0 || c.TLSPort > 65535 || sha == "" {
		return nil
	}
	return &clientTLS{Port: c.TLSPort, SHA256: sha}
}

// clientEndpoint is everything a client command needs to reach the server:
// the plain HTTP base URL, the bearer token and, when the selected profile
// has it, the pinned HTTPS port.
type clientEndpoint struct {
	Host  string
	Token string
	TLS   *clientTLS
}

func clientConfigPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("RACG_CLIENT_CONFIG")); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "racg", "client.json"), nil
}

func clientConfigDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "racg"), nil
}

func clientProfilesDir() (string, error) {
	dir, err := clientConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "clients"), nil
}

func clientProfilePath(name string) (string, error) {
	name = sanitizeClientProfileName(name)
	if name == "" {
		return "", errors.New("profile name is required")
	}
	dir, err := clientProfilesDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name+".json"), nil
}

func autoClientProfileName(host string) string {
	normalized := normalizeClientHost(host)
	if normalized == "" {
		return "default"
	}
	u, err := url.Parse(normalized)
	if err == nil && u.Hostname() != "" {
		return sanitizeClientProfileName(u.Hostname())
	}
	return sanitizeClientProfileName(normalized)
}

func normalizeClientHost(host string) string {
	host = strings.TrimRight(strings.TrimSpace(host), "/")
	if host == "" {
		return ""
	}
	if !strings.Contains(host, "://") {
		host = "http://" + host
	}
	u, err := url.Parse(host)
	if err != nil || u.Host == "" {
		return host
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "8777")
	}
	return strings.TrimRight(u.String(), "/")
}

func sanitizeClientProfileName(name string) string {
	name = strings.TrimSpace(name)
	var b strings.Builder
	lastDash := false
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func saveClientConfig(cfg clientConfig) error {
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return errors.New("token is required")
	}
	p, err := clientConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(p, b, 0o600)
}

func saveNamedClientConfig(name string, cfg clientConfig) (string, error) {
	if strings.TrimSpace(os.Getenv("RACG_CLIENT_CONFIG")) != "" {
		if err := saveClientConfig(cfg); err != nil {
			return "", err
		}
		return clientConfigPath()
	}
	name = sanitizeClientProfileName(name)
	if name == "" {
		return "", errors.New("profile name is required")
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return "", errors.New("host is required")
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return "", errors.New("token is required")
	}
	p, err := clientProfilePath(name)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	b = append(b, '\n')
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return "", err
	}
	return p, nil
}

func loadClientConfig() (clientConfig, error) {
	p, err := clientConfigPath()
	if err != nil {
		return clientConfig{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return clientConfig{}, err
	}
	var cfg clientConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return clientConfig{}, err
	}
	if strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.Token) == "" {
		return clientConfig{}, fmt.Errorf("client config is missing host or token: %s", p)
	}
	return cfg, nil
}

func loadNamedClientConfig(name string) (clientConfig, error) {
	p, err := clientProfilePath(name)
	if err != nil {
		return clientConfig{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return clientConfig{}, err
	}
	var cfg clientConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return clientConfig{}, err
	}
	if strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.Token) == "" {
		return clientConfig{}, fmt.Errorf("client profile is missing host or token: %s", p)
	}
	return cfg, nil
}

func removeClientConfig() error {
	p, err := clientConfigPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func resolveClientAuth(hostFlag, tokenFlag string) (host string, token string, err error) {
	return resolveClientAuthNamed(hostFlag, tokenFlag, "")
}

func resolveClientAuthNamed(hostFlag, tokenFlag, nameFlag string) (host string, token string, err error) {
	host = normalizeClientHost(hostFlag)
	token = strings.TrimSpace(tokenFlag)
	if host != "" && token != "" {
		return host, token, nil
	}
	cfg, cfgErr := loadClientConfigForName(nameFlag)
	if cfgErr == nil {
		if host == "" {
			host = cfg.Host
		}
		if token == "" {
			token = cfg.Token
		}
	}
	if host == "" {
		host = "http://127.0.0.1:8777"
	}
	if token == "" {
		if cfgErr != nil {
			return "", "", cfgErr
		}
		return "", "", errors.New("token is required; pass --token or set RACG_TOKEN")
	}
	return normalizeClientHost(host), token, nil
}

func loadClientConfigForName(nameFlag string) (clientConfig, error) {
	if strings.TrimSpace(os.Getenv("RACG_CLIENT_CONFIG")) != "" {
		return loadClientConfig()
	}
	name := strings.TrimSpace(nameFlag)
	if name == "" {
		name = strings.TrimSpace(os.Getenv("RACG_CLIENT_NAME"))
	}
	if name == "" {
		name = strings.TrimSpace(os.Getenv("RACG_PROFILE"))
	}
	if name != "" {
		return loadNamedClientConfig(name)
	}
	return clientConfig{}, errors.New("client profile is required; pass --name, set RACG_CLIENT_NAME, or pass --host and --token")
}

// loadProfileForLogin reads the profile login is about to overwrite: the
// explicit RACG_CLIENT_CONFIG file, or the named profile.
func loadProfileForLogin(name string) (clientConfig, error) {
	if strings.TrimSpace(os.Getenv("RACG_CLIENT_CONFIG")) != "" {
		return loadClientConfig()
	}
	return loadNamedClientConfig(name)
}

// resolveProfileName is the profile loadClientConfigForName selects: empty
// means the explicit RACG_CLIENT_CONFIG file.
func resolveProfileName(nameFlag string) string {
	if strings.TrimSpace(os.Getenv("RACG_CLIENT_CONFIG")) != "" {
		return ""
	}
	name := strings.TrimSpace(nameFlag)
	if name == "" {
		name = strings.TrimSpace(os.Getenv("RACG_CLIENT_NAME"))
	}
	if name == "" {
		name = strings.TrimSpace(os.Getenv("RACG_PROFILE"))
	}
	return sanitizeClientProfileName(name)
}

// resolveClientEndpoint resolves host and token like resolveClientAuthNamed
// and attaches the pinned HTTPS port of the selected profile, but only when
// the resolved host is that profile's server: an explicit --host pointing
// elsewhere stays plain HTTP.
func resolveClientEndpoint(hostFlag, tokenFlag, nameFlag string) (clientEndpoint, error) {
	host, token, err := resolveClientAuthNamed(hostFlag, tokenFlag, nameFlag)
	if err != nil {
		return clientEndpoint{}, err
	}
	ep := clientEndpoint{Host: host, Token: token}
	cfg, cfgErr := loadClientConfigForName(nameFlag)
	if cfgErr != nil {
		return ep, nil
	}
	if pinned := cfg.tls(); pinned != nil && normalizeClientHost(cfg.Host) == host {
		ep.TLS = pinned
	}
	return ep, nil
}
