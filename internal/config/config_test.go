// Copyright 2026 h179922. Licensed under Apache-2.0. See LICENSE.

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadBaseURLScheme(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		file    string // config.toml contents; empty = no file
		env     string // USPTO_TSDR_BASE_URL; empty = unset
		wantErr bool
		wantURL string
	}{
		{name: "default", wantURL: "https://tsdrapi.uspto.gov/ts/cd"},
		{name: "env https", env: "https://mirror.example.com/ts", wantURL: "https://mirror.example.com/ts"},
		{name: "env loopback http", env: "http://127.0.0.1:8080", wantURL: "http://127.0.0.1:8080"},
		{name: "env plaintext remote", env: "http://tsdrapi.uspto.gov/ts/cd", wantErr: true},
		{name: "file plaintext remote", file: `base_url = "http://evil.example.com"`, wantErr: true},
		{name: "file loopback http", file: `base_url = "http://localhost:9000"`, wantURL: "http://localhost:9000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".toml")
			if tc.file != "" {
				if err := os.WriteFile(path, []byte(tc.file+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("USPTO_TSDR_BASE_URL", tc.env)
			cfg, err := Load(path)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Load() base_url=%q accepted, want error", cfg.BaseURL)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error: %v", err)
			}
			if cfg.BaseURL != tc.wantURL {
				t.Errorf("BaseURL = %q, want %q", cfg.BaseURL, tc.wantURL)
			}
		})
	}
}
