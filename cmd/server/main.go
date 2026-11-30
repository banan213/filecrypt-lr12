package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"lab09/filecrypt/internal/web"
	"log"
	"net"
	"net/http"
	"os"
	"time"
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
	if s.MaxFileBytes < 1 || s.MaxFileBytes > defaults.MaxFile || s.MaxKeyBytes < 1 || s.MaxKeyBytes > defaults.MaxKey {
		log.Fatal("invalid file or PEM size limit")
	}
	if e != nil || host != "127.0.0.1" || port == "" || s.MaxRequestBytes < cryptMin() || s.MaxRequestBytes > 21*1024*1024 || s.ReadTimeoutSeconds < 1 || s.ReadTimeoutSeconds > 120 || s.WriteTimeoutSeconds < 1 || s.WriteTimeoutSeconds > 120 || s.MaxConcurrent < 1 || s.MaxConcurrent > 4 {
		log.Fatal("invalid configuration: loopback only; bounded resources required")
	}
	root, e := os.MkdirTemp("", "lab09-session-*")
	if e != nil {
		log.Fatal(e)
	}
	// A crash may leave this directory: see README cleanup procedure.
	defer os.RemoveAll(root)
	cfg := web.DefaultConfig()
	cfg.Addr = s.Addr
	cfg.TempRoot = root
	cfg.MaxRequest = s.MaxRequestBytes
	cfg.MaxFile = s.MaxFileBytes
	cfg.MaxKey = s.MaxKeyBytes
	cfg.ReadTimeout = time.Duration(s.ReadTimeoutSeconds) * time.Second
	cfg.WriteTimeout = time.Duration(s.WriteTimeoutSeconds) * time.Second
	cfg.MaxConcurrent = s.MaxConcurrent
	srv := &http.Server{Addr: cfg.Addr, Handler: web.New(cfg, log.New(os.Stdout, "", log.LstdFlags)), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: cfg.ReadTimeout, WriteTimeout: cfg.WriteTimeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024}
	fmt.Println("Open http://" + cfg.Addr + " ; stop: Ctrl+C")
	if e = srv.ListenAndServe(); e != nil && !errors.Is(e, http.ErrServerClosed) {
		log.Print(e)
	}
}
func cryptMin() int64 { return 1024 }
