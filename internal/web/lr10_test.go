package web

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http/httptest"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"lab09/filecrypt/internal/cryptobox"
)

func TestLiteralFileLimit(t *testing.T) {
	fixture(t)
	for _, n := range []int{20*1024*1024 - 1, 20 * 1024 * 1024, 20*1024*1024 + 1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.TempRoot = t.TempDir()
			b, ct := body(make([]byte, n), pubPEM)
			w := request(New(cfg, nil), "/api/encrypt", b, ct)
			want := 200
			if n > 20*1024*1024 {
				want = 413
			}
			if w.Code != want {
				t.Fatalf("source bytes=%d: got %d, want %d", n, w.Code, want)
			}
		})
	}
}

func measuredBody(t *testing.T, input, key []byte, pad int) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	if err := writer.SetBoundary("lr10-fixture"); err != nil {
		t.Fatal(err)
	}
	header := textproto.MIMEHeader{}
	header.Set("Content-Disposition", `form-data; name="file"; filename="example.bin"`)
	header.Set("Content-Type", "application/octet-stream")
	header.Set("X-Fixture-Padding", strings.Repeat("a", pad))
	file, err := writer.CreatePart(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write(input); err != nil {
		t.Fatal(err)
	}
	k, err := writer.CreateFormFile("key", "example.pem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = k.Write(key); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), writer.FormDataContentType()
}

func TestRequestBodyAtConfiguredDefault(t *testing.T) {
	fixture(t)
	cfg := DefaultConfig()
	cfg.TempRoot = t.TempDir()
	handler := New(cfg, nil)
	data := bytes.Repeat([]byte{'Z'}, 20*1024*1024)
	base, _ := measuredBody(t, data, pubPEM, 0)
	for _, delta := range []int{-1, 0, 1} {
		t.Run(fmt.Sprint(delta), func(t *testing.T) {
			target := 21*1024*1024 + delta
			b, ct := measuredBody(t, data, pubPEM, target-len(base))
			if len(b) != target {
				t.Fatal("incorrect fixture length")
			}
			w := request(handler, "/api/encrypt", b, ct)
			if delta == 1 {
				if w.Code != 413 || w.Header().Get("Content-Disposition") != "" {
					t.Fatalf("got %d; expected 413 without attachment", w.Code)
				}
				return
			}
			if w.Code != 200 {
				t.Fatalf("expected 200 for %d bytes, got %d", target, w.Code)
			}
			restored, err := cryptobox.Decrypt(w.Body.Bytes(), privPEM)
			if err != nil || !bytes.Equal(restored, data) {
				t.Fatal("incorrect file")
			}
		})
	}
}

func TestPEMBoundariesAndRSAProfiles(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TempRoot = t.TempDir()
	handler := New(cfg, nil)
	for _, bits := range []int{2048, 3072, 4096} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, bits)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			priv, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			pk := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
			sk := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
			// For each RSA field length test the independently specified default file boundary.
			input := bytes.Repeat([]byte{9}, 20*1024*1024)
			for _, lenPEM := range []int{16383, 16384, 16385} {
				if lenPEM != 16384 {
					input = []byte("PEM-boundary")
				}
				if lenPEM == 16384 {
					input = bytes.Repeat([]byte{9}, 20*1024*1024)
				}
				padded := func(p []byte) []byte { return append(bytes.Clone(p), bytes.Repeat([]byte{' '}, lenPEM-len(p))...) }
				b, ct := body(input, padded(pk))
				w := request(handler, "/api/encrypt", b, ct)
				if lenPEM == 16385 {
					if w.Code != 413 {
						t.Fatalf("public PEM +1 got %d", w.Code)
					}
					enc, err := cryptobox.Encrypt(input, pk)
					if err != nil {
						t.Fatal(err)
					}
					b, ct = body(enc, padded(sk))
					if got := request(handler, "/api/decrypt", b, ct); got.Code != 413 {
						t.Fatalf("private PEM +1 got %d", got.Code)
					}
					continue
				}
				if w.Code != 200 || w.Body.Len() != len(input)+36+bits/8 {
					t.Fatalf("bad result for RSA-%d / PEM %d, HTTP %d", bits, lenPEM, w.Code)
				}
				b, ct = body(w.Body.Bytes(), padded(sk))
				r := request(handler, "/api/decrypt", b, ct)
				if r.Code != 200 || !bytes.Equal(r.Body.Bytes(), input) {
					t.Fatal("restore mismatch")
				}
			}
		})
	}
}

type writeObserver struct {
	*httptest.ResponseRecorder
	write func([]byte) (int, error)
}

func (w *writeObserver) Write(b []byte) (int, error) { return w.write(b) }

func TestDataLifecycle(t *testing.T) {
	fixture(t)
	cfg := DefaultConfig()
	cfg.TempRoot = t.TempDir()
	var logs bytes.Buffer
	handler := New(cfg, log.New(&logs, "", 0))
	source := []byte("lr10-private-training-marker")
	b, ct := body(source, pubPEM)
	r := httptest.NewRequest("POST", "http://"+cfg.Addr+"/api/encrypt", bytes.NewReader(b))
	r.Header.Set("Content-Type", ct)
	r.Header.Set("X-Lab-Request", "1")
	observed := false
	w := &writeObserver{ResponseRecorder: httptest.NewRecorder(), write: func(p []byte) (int, error) {
		entries, err := os.ReadDir(cfg.TempRoot)
		if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "lab09-result-") {
			t.Fatal("expected one generated temporary result during delivery")
		}
		observed = true
		return 0, io.ErrClosedPipe
	}}
	handler.ServeHTTP(w, r)
	entries, err := os.ReadDir(cfg.TempRoot)
	if !observed || err != nil || len(entries) != 0 {
		t.Fatal("interrupted delivery cleanup failed")
	}
	enc, err := cryptobox.Encrypt(source, pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	enc[len(enc)-1] ^= 1
	// The unavailable directory distinguishes authentication refusal from attempted result creation (500).
	cfg.TempRoot = cfg.TempRoot + "/absent"
	b, ct = body(enc, privPEM)
	bad := request(New(cfg, log.New(&logs, "", 0)), "/api/decrypt", b, ct)
	if bad.Code != 400 || bad.Header().Get("Content-Disposition") != "" {
		t.Fatal("invalid tag reached output store")
	}
	for _, s := range []string{string(source), "outside.txt", string(bytes.Split(pubPEM, []byte("\n"))[1]), string(bytes.Split(privPEM, []byte("\n"))[1])} {
		if strings.Contains(logs.String(), s) {
			t.Fatal("training marker leaked to log")
		}
	}
}

func TestTwoSlotsThenRecovery(t *testing.T) {
	fixture(t)
	cfg := DefaultConfig()
	cfg.TempRoot = t.TempDir()
	handler := New(cfg, nil)
	var wg sync.WaitGroup
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	defer func() { close(release); wg.Wait() }()
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, ct := body([]byte("slot"), pubPEM)
			req := httptest.NewRequest("POST", "http://"+cfg.Addr+"/api/encrypt", bytes.NewReader(b))
			req.Header.Set("Content-Type", ct)
			req.Header.Set("X-Lab-Request", "1")
			w := &writeObserver{ResponseRecorder: httptest.NewRecorder(), write: func(p []byte) (int, error) { arrived <- struct{}{}; <-release; return len(p), nil }}
			handler.ServeHTTP(w, req)
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatal("requests did not reach output")
		}
	}
	if got := request(handler, "/api/keys", nil, ""); got.Code != 429 {
		t.Fatalf("expected 429, got %d", got.Code)
	}
	release <- struct{}{}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		b, ct := body([]byte("next"), pubPEM)
		w := request(handler, "/api/encrypt", b, ct)
		if w.Code == 200 {
			return
		}
		if w.Code != 429 {
			t.Fatalf("next request returned %d", w.Code)
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal(errors.New("slot did not become available"))
}
