package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestHealthzAndVersionEndpoints(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TempRoot = t.TempDir()
	cfg.Build = BuildInfo{
		Version:   "1.2.0-test",
		Commit:    "abcdef1234567890",
		BuildTime: "2026-12-14T09:00:00Z",
	}
	h := New(cfg, nil)

	// GET /healthz returns 200 with readiness metadata when TempRoot is writable.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("healthz got %d, want 200: %s", w.Code, w.Body.String())
	}
	var health map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["status"] != "ok" || health["temp_store"] != "ready" || health["commit"] != "abcdef1234567890" {
		t.Fatalf("unexpected healthz payload: %+v", health)
	}

	// POST /healthz is rejected with 405.
	postHealth := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/healthz", nil)
	wPost := httptest.NewRecorder()
	h.ServeHTTP(wPost, postHealth)
	if wPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz got %d, want 405", wPost.Code)
	}

	// GET /version returns non-secret build metadata.
	verReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/version", nil)
	wVer := httptest.NewRecorder()
	h.ServeHTTP(wVer, verReq)
	if wVer.Code != http.StatusOK {
		t.Fatalf("version got %d, want 200", wVer.Code)
	}
	var ver map[string]string
	if err := json.Unmarshal(wVer.Body.Bytes(), &ver); err != nil {
		t.Fatal(err)
	}
	if ver["service"] != "filecrypt" || ver["commit"] != "abcdef1234567890" || ver["version"] != "1.2.0-test" {
		t.Fatalf("unexpected version payload: %+v", ver)
	}

	// GET /healthz fails with 503 when TempRoot is unavailable.
	badCfg := cfg
	badCfg.TempRoot = filepath.Join(cfg.TempRoot, "missing-dir")
	badH := New(badCfg, nil)
	wBad := httptest.NewRecorder()
	badH.ServeHTTP(wBad, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/healthz", nil))
	if wBad.Code != http.StatusServiceUnavailable {
		t.Fatalf("degraded healthz got %d, want 503", wBad.Code)
	}
}

func TestContainerAllowedHostsAndOrigins(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Addr = "0.0.0.0:10000"
	cfg.TempRoot = t.TempDir()
	cfg.AllowedHosts = []string{"filecrypt-lr12.onrender.com", "127.0.0.1:10000"}
	cfg.AllowedOrigins = []string{"https://filecrypt-lr12.onrender.com", "http://127.0.0.1:10000"}
	h := New(cfg, nil)

	// Allowed Render HTTPS host and origin succeed.
	rOk := httptest.NewRequest(http.MethodPost, "http://filecrypt-lr12.onrender.com/api/keys", nil)
	rOk.Host = "filecrypt-lr12.onrender.com"
	rOk.Header.Set("Origin", "https://filecrypt-lr12.onrender.com")
	rOk.Header.Set("X-Lab-Request", "1")
	wOk := httptest.NewRecorder()
	h.ServeHTTP(wOk, rOk)
	if wOk.Code != http.StatusOK {
		t.Fatalf("allowed Render request got %d, want 200: %s", wOk.Code, wOk.Body.String())
	}

	// Foreign Host is still rejected with 403.
	rBadHost := httptest.NewRequest(http.MethodGet, "http://evil.invalid/version", nil)
	rBadHost.Host = "evil.invalid"
	wBadHost := httptest.NewRecorder()
	h.ServeHTTP(wBadHost, rBadHost)
	if wBadHost.Code != http.StatusForbidden {
		t.Fatalf("foreign host got %d, want 403", wBadHost.Code)
	}

	// Foreign Origin is still rejected with 403.
	rBadOrigin := httptest.NewRequest(http.MethodPost, "http://filecrypt-lr12.onrender.com/api/keys", nil)
	rBadOrigin.Host = "filecrypt-lr12.onrender.com"
	rBadOrigin.Header.Set("Origin", "https://attacker.invalid")
	rBadOrigin.Header.Set("X-Lab-Request", "1")
	wBadOrigin := httptest.NewRecorder()
	h.ServeHTTP(wBadOrigin, rBadOrigin)
	if wBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("foreign origin got %d, want 403", wBadOrigin.Code)
	}
}
