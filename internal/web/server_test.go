package web

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"lab09/filecrypt/internal/cryptobox"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var keyOnce sync.Once
var pubPEM, privPEM []byte

func fixture(t *testing.T) {
	t.Helper()
	keyOnce.Do(func() {
		k, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			panic(e)
		}
		pu, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		pr, _ := x509.MarshalPKCS8PrivateKey(k)
		pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pu})
		privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pr})
	})
}
func body(file, key []byte) ([]byte, string) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	p, _ := w.CreateFormFile("file", "../../outside.txt")
	_, _ = p.Write(file)
	p, _ = w.CreateFormFile("key", "key.pem")
	_, _ = p.Write(key)
	_ = w.Close()
	return b.Bytes(), w.FormDataContentType()
}
func request(h http.Handler, path string, b []byte, ct string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://127.0.0.1:8080"+path, bytes.NewReader(b))
	r.Header.Set("X-Lab-Request", "1")
	r.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestHTTPRoundTripAndCleanup(t *testing.T) {
	fixture(t)
	cfg := DefaultConfig()
	cfg.TempRoot = t.TempDir()
	var logs bytes.Buffer
	h := New(cfg, log.New(&logs, "", 0))
	for name, input := range map[string][]byte{"empty": {}, "text": []byte("training-content-unique"), "binary": {0, 255, 1}, "limit": bytes.Repeat([]byte{1}, cryptobox.MaxFile)} {
		t.Run(name, func(t *testing.T) {
			b, ct := body(input, pubPEM)
			w := request(h, "/api/encrypt", b, ct)
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			b, ct = body(w.Body.Bytes(), privPEM)
			w = request(h, "/api/decrypt", b, ct)
			if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), input) {
				t.Fatal(w.Code, "restore mismatch")
			}
			if w.Header().Get("Content-Disposition") == "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("headers")
			}
			entries, _ := os.ReadDir(cfg.TempRoot)
			if len(entries) != 0 {
				t.Fatal("temp leak")
			}
		})
	}
	if strings.Contains(logs.String(), "training-content-unique") || strings.Contains(logs.String(), "PRIVATE KEY") {
		t.Fatal("secret logged")
	}
}
func TestHTTPFailures(t *testing.T) {
	fixture(t)
	cfg := DefaultConfig()
	cfg.TempRoot = t.TempDir()
	h := New(cfg, nil)
	enc, _ := cryptobox.Encrypt([]byte("training"), pubPEM)
	enc[len(enc)-1] ^= 1
	for _, tc := range []struct {
		name, path string
		file, key  []byte
		status     int
	}{{"badtag", "/api/decrypt", enc, privPEM, 400}, {"badkey", "/api/encrypt", nil, privPEM, 400}, {"oversize", "/api/encrypt", make([]byte, cryptobox.MaxFile+1), pubPEM, 413}, {"keylimit", "/api/encrypt", nil, make([]byte, MaxKey+1), 413}} {
		t.Run(tc.name, func(t *testing.T) {
			b, ct := body(tc.file, tc.key)
			w := request(h, tc.path, b, ct)
			if w.Code != tc.status || w.Header().Get("Content-Disposition") != "" {
				t.Fatal(w.Code, w.Body.String())
			}
			entries, _ := os.ReadDir(cfg.TempRoot)
			if len(entries) != 0 {
				t.Fatal("temp leak")
			}
		})
	}
	for _, b := range [][]byte{nil, []byte("malformed")} {
		if w := request(h, "/api/encrypt", b, "text/plain"); w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	cfg.TempRoot = filepath.Join(cfg.TempRoot, "absent")
	h = New(cfg, nil)
	b, ct := body(nil, pubPEM)
	if w := request(h, "/api/encrypt", b, ct); w.Code != 500 {
		t.Fatal("storage failure", w.Code)
	}
}
func TestHostOriginMethodAndHeaders(t *testing.T) {
	h := New(DefaultConfig(), nil)
	for _, tc := range []struct {
		method, path, host, origin, custom string
		status                             int
	}{{"GET", "/", "127.0.0.1:8080", "", "", 200}, {"POST", "/api/keys", "evil.invalid", "", "1", 403}, {"POST", "/api/keys", "127.0.0.1:8080", "https://evil.invalid", "1", 403}, {"POST", "/api/keys", "127.0.0.1:8080", "", "", 403}, {"GET", "/api/keys", "127.0.0.1:8080", "", "", 405}, {"POST", "/missing", "127.0.0.1:8080", "", "1", 404}} {
		r := httptest.NewRequest(tc.method, "http://127.0.0.1:8080"+tc.path, nil)
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-Lab-Request", tc.custom)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%+v: %d", tc, w.Code)
		}
	}
}
func TestRequestBoundary(t *testing.T) {
	fixture(t)
	b, ct := body([]byte("abc"), pubPEM)
	for _, diff := range []int{0, -1} {
		cfg := DefaultConfig()
		cfg.TempRoot = t.TempDir()
		cfg.MaxRequest = int64(len(b) + diff)
		w := request(New(cfg, nil), "/api/encrypt", b, ct)
		want := 200
		if diff < 0 {
			want = 413
		}
		if w.Code != want {
			t.Fatal(diff, w.Code, w.Body.String())
		}
	}
}
func TestMultipartSchema(t *testing.T) {
	fixture(t)
	for _, names := range [][]string{{"file"}, {"file", "file", "key"}, {"file", "key", "extra"}} {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		for _, name := range names {
			p, _ := mw.CreateFormFile(name, "demo")
			_, _ = p.Write(pubPEM)
		}
		_ = mw.Close()
		if w := request(New(DefaultConfig(), nil), "/api/encrypt", b.Bytes(), mw.FormDataContentType()); w.Code != 400 {
			t.Fatal(names, w.Code)
		}
	}
}
func TestConcurrentAndBusy(t *testing.T) {
	fixture(t)
	cfg := DefaultConfig()
	cfg.TempRoot = t.TempDir()
	h := New(cfg, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, ct := body([]byte("parallel"), pubPEM)
			r, _ := http.NewRequest("POST", srv.URL+"/api/encrypt", bytes.NewReader(b))
			r.Host = cfg.Addr
			r.Header.Set("Content-Type", ct)
			r.Header.Set("X-Lab-Request", "1")
			res, e := srv.Client().Do(r)
			if e != nil {
				t.Error(e)
				return
			}
			defer res.Body.Close()
			_, _ = io.Copy(io.Discard, res.Body)
			if res.StatusCode != 200 && res.StatusCode != 429 {
				t.Error(res.StatusCode)
			}
		}()
	}
	wg.Wait()
	entries, _ := os.ReadDir(cfg.TempRoot)
	if len(entries) != 0 {
		t.Fatal("concurrent leak")
	}
	a := &app{cfg: cfg, slots: make(chan struct{}, 1)}
	a.slots <- struct{}{}
	if w := request(http.HandlerFunc(a.serve), "/api/keys", nil, ""); w.Code != 429 {
		t.Fatal("busy", w.Code)
	}
}
func TestKeysEndpoint(t *testing.T) {
	w := request(New(DefaultConfig(), nil), "/api/keys", nil, "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var k cryptobox.KeyPair
	if e := json.Unmarshal(w.Body.Bytes(), &k); e != nil || !strings.Contains(k.Private, "PRIVATE KEY") {
		t.Fatal("key response")
	}
}
