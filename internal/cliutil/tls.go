// Copyright 2026 h179922. Licensed under Apache-2.0. See LICENSE.

package cliutil

// PATCH: hardened stdlib HTTP transport shared by every outbound request
// (API client, webhook delivery, feedback POST, reachability probe). Replaces
// the surf/utls Chrome-impersonation client, which ran with
// InsecureSkipVerify: true because .SecureTLS() was never called.

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// curvePreferences lists key-exchange groups in preference order: hybrid
// post-quantum groups first, then classical P-384. X25519 and P-256 are
// deliberately absent. Verified live 2026-12-05: tsdrapi.uspto.gov rejects
// both hybrid groups and completes the TLS 1.3 handshake on P-384, so this
// list works today and upgrades to hybrid when USPTO enables it.
var curvePreferences = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.CurveP384,
}

// NewHardenedTransport returns a fresh clone of http.DefaultTransport
// (keeping proxy-from-environment, HTTP/2 and connection pooling) with TLS
// 1.3 as the floor, full certificate verification, and the PQC-first curve
// list above. Callers that need a private copy (tests adding RootCAs) use
// this; everyone else shares sharedTransport via NewHTTPClient.
func NewHardenedTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: append([]tls.CurveID(nil), curvePreferences...),
	}
	return t
}

var sharedTransport = NewHardenedTransport()

// NewHTTPClient returns an *http.Client on the shared hardened transport.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: sharedTransport}
}

// ValidateRemoteURL requires an absolute https:// URL. Plain http:// is
// accepted only for loopback hosts (localhost, 127.0.0.0/8, ::1) so local
// mock servers keep working without opening a plaintext path to the network.
func ValidateRemoteURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("URL %q has no host", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("refusing plaintext http:// URL %q: use https:// (http:// is allowed only for localhost, 127.0.0.1 or ::1)", raw)
	default:
		return fmt.Errorf("URL %q must use https://", raw)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
