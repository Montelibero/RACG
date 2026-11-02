package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/itolstov/racg/internal/auth"
	"github.com/itolstov/racg/internal/config"
)

func TestExpiredSessionExtensionPersistsAcrossRestart(t *testing.T) {
	cfg := config.Defaults()
	cfg.DBPath = filepath.Join(t.TempDir(), "racg.db")

	s1, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	token, _ := s1.Tokens().Issue("sess-extend", "client-extend", time.Millisecond)
	deadline := time.Now().Add(time.Second)
	for {
		_, err := s1.Tokens().Verify(token)
		if err == auth.ErrSessionExpired {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("token did not expire, last error %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := s1.Tokens().ExtendSession("sess-extend", time.Hour); err != nil {
		t.Fatalf("extend: %v", err)
	}
	if err := s1.Store().Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}

	s2, err := New(cfg)
	if err != nil {
		t.Fatalf("New after restart: %v", err)
	}
	defer s2.Store().Close()

	claims, err := s2.Tokens().Verify(token)
	if err != nil {
		t.Fatalf("verify after restart: %v", err)
	}
	if claims.SessionID != "sess-extend" || claims.ClientID != "client-extend" {
		t.Fatalf("claims=%+v", claims)
	}
}
