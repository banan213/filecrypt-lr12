package web

import (
	"embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"lab09/filecrypt/internal/cryptobox"
)

//go:embed index.html app.js style.css
var assets embed.FS

var indexPage = template.Must(template.ParseFS(assets, "index.html"))

const MaxRequest = 21 * 1024 * 1024
const MaxKey = 16 * 1024

type BuildInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
}

type Config struct {
	Addr           string
	TempRoot       string
	MaxRequest     int64
	MaxFile        int
	MaxKey         int
	ReadTimeout    time.Duration
	WriteTimeout   time.Duration
	MaxConcurrent  int
	AllowedHosts   []string
	AllowedOrigins []string
	Build          BuildInfo
}

func DefaultConfig() Config {
	return Config{
		Addr:          "127.0.0.1:8080",
		MaxRequest:    MaxRequest,
		MaxFile:       cryptobox.MaxFile,
		MaxKey:        MaxKey,
		ReadTimeout:   15 * time.Second,
		WriteTimeout:  30 * time.Second,
		MaxConcurrent: 2,
		Build: BuildInfo{
			Version:   "dev",
			Commit:    "unknown",
			BuildTime: "unknown",
		},
	}
}

type app struct {
	cfg    Config
	slots  chan struct{}
	logger *log.Logger
}

func New(cfg Config, logger *log.Logger) http.Handler {
	if cfg.Build.Version == "" {
		cfg.Build.Version = "dev"
	}
	if cfg.Build.Commit == "" {
		cfg.Build.Commit = "unknown"
	}
	if cfg.Build.BuildTime == "" {
		cfg.Build.BuildTime = "unknown"
	}
	a := &app{cfg, make(chan struct{}, cfg.MaxConcurrent), logger}
	return http.HandlerFunc(a.serve)
}
func (a *app) isAllowedHost(host string) bool {
	if len(a.cfg.AllowedHosts) == 0 {
		return host == a.cfg.Addr
	}
	for _, allowed := range a.cfg.AllowedHosts {
		if strings.EqualFold(host, allowed) {
			return true
		}
	}
	return false
}
func (a *app) isAllowedOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	if len(a.cfg.AllowedOrigins) == 0 {
		return origin == "http://"+a.cfg.Addr
	}
	for _, allowed := range a.cfg.AllowedOrigins {
		if strings.EqualFold(origin, allowed) {
			return true
		}
	}
	return false
}
func (a *app) checkTempStore() error {
	if a.cfg.TempRoot == "" {
		return errors.New("temp root not configured")
	}
	probe, err := os.CreateTemp(a.cfg.TempRoot, "healthz-*")
	if err != nil {
		return err
	}
	name := probe.Name()
	_ = probe.Close()
	return os.Remove(name)
}
func fail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
func (a *app) serve(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	defer func() {
		if a.logger != nil {
			a.logger.Printf("method=%s duration_ms=%d", r.Method, time.Since(start).Milliseconds())
		}
	}()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			fail(w, 405, "потрібен GET")
			return
		}
		if err := a.checkTempStore(); err != nil || a.cfg.MaxConcurrent < 1 {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     "degraded",
				"temp_store": "unavailable",
			})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "ok",
			"temp_store":     "ready",
			"max_concurrent": a.cfg.MaxConcurrent,
			"version":        a.cfg.Build.Version,
			"commit":         a.cfg.Build.Commit,
		})
		return
	}
	if !a.isAllowedHost(r.Host) {
		fail(w, 403, "недозволений Host")
		return
	}
	if r.URL.Path == "/version" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			fail(w, 405, "потрібен GET")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"service":    "filecrypt",
			"version":    a.cfg.Build.Version,
			"commit":     a.cfg.Build.Commit,
			"build_time": a.cfg.Build.BuildTime,
			"scheme":     cryptobox.Scheme,
		})
		return
	}
	if r.Method == http.MethodGet {
		file := ""
		switch r.URL.Path {
		case "/":
			file = "index.html"
		case "/app.js":
			file = "app.js"
		case "/style.css":
			file = "style.css"
		}
		if file != "" {
			if file == "index.html" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_ = indexPage.Execute(w, a.cfg)
				return
			}
			b, e := assets.ReadFile(file)
			if e != nil {
				fail(w, 500, "ресурс недоступний")
				return
			}
			types := map[string]string{"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8"}
			w.Header().Set("Content-Type", types[file])
			_, _ = w.Write(b)
			return
		}
	}
	switch r.URL.Path {
	case "/api/keys", "/api/encrypt", "/api/decrypt":
	default:
		fail(w, 404, "маршрут не знайдено")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(w, 405, "потрібен POST")
		return
	}
	if r.Header.Get("X-Lab-Request") != "1" || !a.isAllowedOrigin(r.Header.Get("Origin")) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		fail(w, 403, "недозволене джерело запиту")
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		fail(w, 429, "сервер зайнятий; повторіть пізніше")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.cfg.MaxRequest)
	defer r.Body.Close()
	if r.URL.Path == "/api/keys" {
		// No request payload is allowed; generation parameters are server controlled.
		b, e := io.ReadAll(r.Body)
		if e != nil {
			if errors.Is(e, os.ErrDeadlineExceeded) {
				fail(w, http.StatusRequestTimeout, "час читання запиту вичерпано")
				return
			}
			fail(w, 413, "перевищено ліміт запиту")
			return
		}
		if len(b) != 0 {
			fail(w, 400, "тіло запиту має бути порожнім")
			return
		}
		k, e := cryptobox.Generate()
		if e != nil {
			fail(w, 500, "генерація ключів не вдалася")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(k)
		return
	}
	file, key, e := readParts(r, a.cfg)
	defer clear(file)
	defer clear(key)
	if e != nil {
		var large *http.MaxBytesError
		if errors.Is(e, os.ErrDeadlineExceeded) {
			fail(w, http.StatusRequestTimeout, "час читання запиту вичерпано")
		} else if errors.As(e, &large) {
			fail(w, 413, "перевищено ліміт запиту")
		} else {
			fail(w, 400, "потрібні рівно два файлові поля file і key в межах лімітів")
		}
		return
	}
	var result []byte
	name := "encrypted.l09f"
	if r.URL.Path == "/api/encrypt" {
		if len(file) >= a.cfg.MaxFile {
			fail(w, 413, "файл перевищує встановлену межу")
			return
		}
		result, e = cryptobox.Encrypt(file, key)
	} else {
		limit := a.cfg.MaxFile + 548
		if len(file) >= 8 {
			k := int(binary.BigEndian.Uint16(file[6:8]))
			if k == 256 || k == 384 || k == 512 {
				limit = a.cfg.MaxFile + 36 + k
			}
		}
		if len(file) > limit {
			fail(w, 413, "контейнер перевищує ліміт")
			return
		}
		name = "restored.bin"
		result, e = cryptobox.Decrypt(file, key)
	}
	if e != nil {
		fail(w, 400, "некоректні дані, ключ або пошкоджений контейнер")
		return
	}
	defer clear(result)
	if e = r.Context().Err(); e != nil {
		return
	}
	// Only verified results enter the temporary store. User filenames are ignored.
	f, e := os.CreateTemp(a.cfg.TempRoot, "lab09-result-*")
	if e != nil {
		fail(w, 500, "тимчасове сховище недоступне")
		return
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	if _, e = f.Write(result); e != nil {
		fail(w, 500, "запис результату не вдався")
		return
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		fail(w, 500, "читання результату не вдалося")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Content-Length", strconv.Itoa(len(result)))
	w.Header().Set("X-Crypto-Scheme", cryptobox.Scheme)
	w.Header().Set("X-Result-Bytes", strconv.Itoa(len(result)))
	_, _ = io.Copy(w, f) // A disconnect still runs deferred cleanup.
}
func readParts(r *http.Request, cfg Config) (file, key []byte, err error) {
	mr, e := r.MultipartReader()
	if e != nil {
		return nil, nil, e
	}
	seen := map[string]bool{}
	for {
		p, e := mr.NextPart()
		if e == io.EOF {
			break
		}
		if e != nil {
			return file, key, e
		}
		name := p.FormName()
		if (name != "file" && name != "key") || seen[name] || p.FileName() == "" {
			return file, key, fmt.Errorf("unexpected part")
		}
		seen[name] = true
		limit := int64(cfg.MaxFile + 548)
		if name == "key" {
			limit = int64(cfg.MaxKey)
		}
		b, e := io.ReadAll(io.LimitReader(p, limit+1))
		_ = p.Close()
		if e != nil {
			return file, key, e
		}
		if int64(len(b)) > limit {
			return file, key, &http.MaxBytesError{Limit: limit}
		}
		if name == "file" {
			file = b
		} else {
			key = b
		}
	}
	if !seen["file"] || !seen["key"] {
		return file, key, fmt.Errorf("missing part")
	}
	return file, key, nil
}
