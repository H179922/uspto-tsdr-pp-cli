// Copyright 2026 h179922. Licensed under Apache-2.0. See LICENSE.

package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseDeliverSinkWebhookScheme(t *testing.T) {
	if _, err := ParseDeliverSink("webhook:http://hooks.example.com/x"); err == nil {
		t.Error("plaintext remote webhook accepted")
	}
	for _, spec := range []string{"webhook:https://hooks.example.com/x", "webhook:http://127.0.0.1:9/x", "webhook:http://localhost/x"} {
		if _, err := ParseDeliverSink(spec); err != nil {
			t.Errorf("ParseDeliverSink(%q) = %v", spec, err)
		}
	}
}

func TestDeliverWebhookRejectsPlaintextRemote(t *testing.T) {
	err := Deliver(DeliverSink{Scheme: "webhook", Target: "http://hooks.example.com/x"}, []byte("{}"), false)
	if err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("Deliver to plaintext remote: err = %v, want plaintext refusal", err)
	}
}

// loopbackServer records the last request body. httptest.NewServer listens
// on 127.0.0.1 over plain HTTP, which the loopback exception must allow.
func loopbackServer(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func TestDeliverWebhookLoopbackHTTP(t *testing.T) {
	srv, got := loopbackServer(t)
	sink, err := ParseDeliverSink("webhook:" + srv.URL)
	if err != nil {
		t.Fatalf("ParseDeliverSink(%q): %v", srv.URL, err)
	}
	if err := Deliver(sink, []byte(`{"ok":true}`), false); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if *got != `{"ok":true}` {
		t.Errorf("server got %q", *got)
	}
}

func TestPostFeedbackScheme(t *testing.T) {
	entry := FeedbackEntry{Text: "t", CLI: "uspto-tsdr-pp-cli", Timestamp: time.Unix(0, 0).UTC()}
	if err := postFeedback("http://feedback.example.com/in", entry); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("plaintext remote feedback: err = %v, want plaintext refusal", err)
	}
	srv, got := loopbackServer(t)
	if err := postFeedback(srv.URL, entry); err != nil {
		t.Fatalf("loopback feedback: %v", err)
	}
	if !strings.Contains(*got, `"text":"t"`) {
		t.Errorf("server got %q", *got)
	}
}
