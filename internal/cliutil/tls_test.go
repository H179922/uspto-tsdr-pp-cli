// Copyright 2026 h179922. Licensed under Apache-2.0. See LICENSE.

package cliutil

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestHardenedTransportConfig(t *testing.T) {
	for name, tr := range map[string]*http.Transport{
		"fresh":  NewHardenedTransport(),
		"shared": NewHTTPClient(time.Second).Transport.(*http.Transport),
	} {
		cfg := tr.TLSClientConfig
		if cfg == nil {
			t.Fatalf("%s: TLSClientConfig is nil", name)
		}
		if cfg.InsecureSkipVerify {
			t.Errorf("%s: InsecureSkipVerify = true", name)
		}
		if cfg.MinVersion != tls.VersionTLS13 {
			t.Errorf("%s: MinVersion = %#x, want TLS 1.3", name, cfg.MinVersion)
		}
		want := []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384}
		if !slices.Equal(cfg.CurvePreferences, want) {
			t.Errorf("%s: CurvePreferences = %v, want %v", name, cfg.CurvePreferences, want)
		}
		if tr.Proxy == nil {
			t.Errorf("%s: Proxy is nil; clone of DefaultTransport should keep ProxyFromEnvironment", name)
		}
	}
}

// startTLS starts an httptest TLS server whose server-side config is tweaked
// by mutate, and returns it with a hardened client that trusts its cert.
func startTLS(t *testing.T, mutate func(*tls.Config)) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{}
	if mutate != nil {
		mutate(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr := NewHardenedTransport()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	return srv, &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func TestHandshakeNegotiatesHybridMLKEM(t *testing.T) {
	srv, client := startTLS(t, nil)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("version = %s, want TLS 1.3", tls.VersionName(resp.TLS.Version))
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("curve = %s, want X25519MLKEM768", resp.TLS.CurveID)
	}
}

func TestHandshakeFallsBackToP384(t *testing.T) {
	// Mirrors tsdrapi.uspto.gov as probed 2026-12-05: no hybrid groups.
	srv, client := startTLS(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.CurveP384, tls.X25519}
	})
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.TLS.CurveID != tls.CurveP384 {
		t.Errorf("curve = %s, want P-384", resp.TLS.CurveID)
	}
}

func TestHandshakeRejectsTLS12(t *testing.T) {
	srv, client := startTLS(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	resp, err := client.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("TLS 1.2-only server: handshake succeeded, want failure")
	}
}

func TestHandshakeRejectsClassicalOnlyX25519(t *testing.T) {
	srv, client := startTLS(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} })
	resp, err := client.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("X25519/P-256-only server: handshake succeeded, want failure")
	}
}

func TestHandshakeVerifiesCertificate(t *testing.T) {
	srv, _ := startTLS(t, nil)
	// Shared transport uses system roots, which do not include the
	// httptest self-signed cert, so verification must fail.
	resp, err := NewHTTPClient(5 * time.Second).Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("untrusted certificate accepted")
	}
	var unknownAuthority x509.UnknownAuthorityError
	var verifyErr *tls.CertificateVerificationError
	if !errors.As(err, &unknownAuthority) && !errors.As(err, &verifyErr) {
		t.Errorf("want certificate verification error, got %v", err)
	}
}

func TestValidateRemoteURL(t *testing.T) {
	ok := []string{
		"https://tsdrapi.uspto.gov/ts/cd",
		"HTTPS://example.com/hook",
		"http://127.0.0.1:8080/mock",
		"http://127.0.0.2/x",
		"http://localhost:9999",
		"http://LOCALHOST/x",
		"http://[::1]:8080/",
	}
	for _, u := range ok {
		if err := ValidateRemoteURL(u); err != nil {
			t.Errorf("ValidateRemoteURL(%q) = %v, want nil", u, err)
		}
	}
	bad := []string{
		"http://tsdrapi.uspto.gov/ts/cd",
		"http://example.com/hook",
		"http://10.0.0.1/hook",
		"http://localhost.evil.com/",
		"http://127.0.0.1.nip.io/",
		"ftp://example.com/",
		"example.com/hook",
		"https://",
		"",
	}
	for _, u := range bad {
		if err := ValidateRemoteURL(u); err == nil {
			t.Errorf("ValidateRemoteURL(%q) = nil, want error", u)
		}
	}
}
