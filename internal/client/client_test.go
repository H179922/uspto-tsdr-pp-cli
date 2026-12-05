// Copyright 2026 h179922. Licensed under Apache-2.0. See LICENSE.

package client

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	"uspto-tsdr-pp-cli/internal/config"
)

func TestNewUsesVerifiedTLS13Transport(t *testing.T) {
	c := New(&config.Config{BaseURL: "https://tsdrapi.uspto.gov/ts/cd"}, 7*time.Second, 0)
	tr, ok := c.HTTPClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport is %T, want *http.Transport", c.HTTPClient.Transport)
	}
	cfg := tr.TLSClientConfig
	if cfg == nil || cfg.InsecureSkipVerify {
		t.Fatalf("TLSClientConfig = %+v; certificate verification must be on", cfg)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %#x, want TLS 1.3", cfg.MinVersion)
	}
	if cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Errorf("first curve = %s, want X25519MLKEM768", cfg.CurvePreferences[0])
	}
	if c.HTTPClient.Timeout != 7*time.Second {
		t.Errorf("Timeout = %s, want 7s", c.HTTPClient.Timeout)
	}
	if c.HTTPClient.Jar == nil {
		t.Error("cookie jar missing (surf Session() parity)")
	}
}
