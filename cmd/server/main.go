package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"lab09/filecrypt/internal/web"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	buildVersion = "dev"
	buildCommit  = "unknown"
	buildTime    = "unknown"
)

type settings struct {
	Addr                string `json:"addr"`
	MaxRequestBytes     int64  `json:"max_request_bytes"`
	MaxFileBytes        int    `json:"max_file_bytes"`
	MaxKeyBytes         int    `json:"max_key_bytes"`
	ReadTimeoutSeconds  int    `json:"read_timeout_seconds"`
	WriteTimeoutSeconds int    `json:"write_timeout_seconds"`
	MaxConcurrent       int    `json:"max_concurrent"`
}

func splitCSV(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func appendUnique(items []string, values ...string) []string {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		exists := false
		for _, existing := range items {
			if strings.EqualFold(existing, v) {
				exists = true
				break
			}
		}
		if !exists {
			items = append(items, v)
		}
	}
	return items
}

func main() {
	path := flag.String("config", "config.json", "configuration path")
	flag.Parse()
	b, e := os.ReadFile(*path)
	if e != nil {
		log.Fatal(e)
	}
	defaults := web.DefaultConfig()
	s := settings{MaxFileBytes: defaults.MaxFile, MaxKeyBytes: defaults.MaxKey}
	if e = json.Unmarshal(b, &s); e != nil {
		log.Fatal(e)
	}
	host, port, e := net.SplitHostPort(s.Addr)
	if e != nil {
		log.Fatal("invalid configuration: malformed addr")
	}

	bindHost := strings.TrimSpace(os.Getenv("BIND_HOST"))
	envPort := strings.TrimSpace(os.Getenv("PORT"))
	if envPort != "" {
		pNum, err := strconv.Atoi(envPort)
		if err != nil || pNum < 1 || pNum > 65535 {
			log.Fatal("invalid configuration: PORT must be between 1 and 65535")
		}
		port = envPort
	}
	if bindHost != "" {
		if bindHost != "127.0.0.1" && bindHost != "0.0.0.0" {
			log.Fatal("invalid configuration: BIND_HOST must be 127.0.0.1 or 0.0.0.0")
		}
		host = bindHost
	} else if host != "127.0.0.1" {
		log.Fatal("invalid configuration: loopback only; bounded resources required")
	}

	if s.MaxFileBytes < 1 || s.MaxFileBytes > defaults.MaxFile || s.MaxKeyBytes < 1 || s.MaxKeyBytes > defaults.MaxKey {
		log.Fatal("invalid file or PEM size limit")
	}
	if port == "" || s.MaxRequestBytes < cryptMin() || s.MaxRequestBytes > 21*1024*1024 || s.ReadTimeoutSeconds < 1 || s.ReadTimeoutSeconds > 120 || s.WriteTimeoutSeconds < 1 || s.WriteTimeoutSeconds > 120 || s.MaxConcurrent < 1 || s.MaxConcurrent > 4 {
		log.Fatal("invalid configuration: loopback only; bounded resources required")
	}

	root, e := os.MkdirTemp("", "lab09-session-*")
	if e != nil {
		log.Fatal(e)
	}
	// A crash may leave this directory: see README cleanup procedure.
	defer os.RemoveAll(root)

	listenAddr := net.JoinHostPort(host, port)
	var allowedHosts []string
	var allowedOrigins []string
	if rawHosts := os.Getenv("ALLOWED_HOSTS"); rawHosts != "" {
		allowedHosts = appendUnique(allowedHosts, splitCSV(rawHosts)...)
	}
	if rawOrigins := os.Getenv("ALLOWED_ORIGINS"); rawOrigins != "" {
		allowedOrigins = appendUnique(allowedOrigins, splitCSV(rawOrigins)...)
	}
	if renderHost := strings.TrimSpace(os.Getenv("RENDER_EXTERNAL_HOSTNAME")); renderHost != "" {
		allowedHosts = appendUnique(allowedHosts, renderHost, "127.0.0.1:"+port, "localhost:"+port)
		allowedOrigins = appendUnique(allowedOrigins, "https://"+renderHost, "http://127.0.0.1:"+port, "http://localhost:"+port)
	} else if host == "0.0.0.0" {
		allowedHosts = appendUnique(allowedHosts, "127.0.0.1:"+port, "localhost:"+port)
		allowedOrigins = appendUnique(allowedOrigins, "http://127.0.0.1:"+port, "http://localhost:"+port)
	}

	cfg := web.DefaultConfig()
	cfg.Addr = listenAddr
	cfg.TempRoot = root
	cfg.MaxRequest = s.MaxRequestBytes
	cfg.MaxFile = s.MaxFileBytes
	cfg.MaxKey = s.MaxKeyBytes
	cfg.ReadTimeout = time.Duration(s.ReadTimeoutSeconds) * time.Second
	cfg.WriteTimeout = time.Duration(s.WriteTimeoutSeconds) * time.Second
	cfg.MaxConcurrent = s.MaxConcurrent
	cfg.AllowedHosts = allowedHosts
	cfg.AllowedOrigins = allowedOrigins
	cfg.Build = web.BuildInfo{
		Version:   buildVersion,
		Commit:    buildCommit,
		BuildTime: buildTime,
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           web.New(cfg, log.New(os.Stdout, "", log.LstdFlags)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	fmt.Println("Open http://" + cfg.Addr + " ; stop: Ctrl+C")
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown error: %v", err)
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Print(err)
		}
	}
}
func cryptMin() int64 { return 1024 }
