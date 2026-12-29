package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	cfgPath := flag.String("config", "/etc/egressd/config.json", "config path")
	flag.Parse()

	s := &State{startedAt: time.Now()}
	if err := s.reload(*cfgPath); err != nil {
		log.Fatalf("reload: %v", err)
	}
	if err := s.serveDNS(); err != nil {
		log.Fatalf("dns listen: %v", err)
	}
	log.Printf("egressd dns on %s", s.config().DNSListen)

	go func() {
		if err := s.serveProxy(); err != nil {
			log.Fatalf("proxy listen: %v", err)
		}
	}()
	log.Printf("egressd proxy on %s", s.config().ProxyListen)

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := s.reload(*cfgPath); err != nil {
				log.Printf("reload failed: %v", err)
			} else {
				log.Printf("reloaded config")
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		s.decMu.Lock()
		nd := len(s.decisions)
		s.decMu.Unlock()
		s.dnsMu.Lock()
		ndns := len(s.dnsDecisions)
		s.dnsMu.Unlock()
		s.bindMu.Lock()
		nb := len(s.bindings)
		s.bindMu.Unlock()
		jsonResponse(w, map[string]any{
			"uptime_s":       time.Since(s.startedAt).Seconds(),
			"decisions":      nd,
			"dns_decisions":  ndns,
			"bindings":       nb,
			"policy_version": s.policyVersion,
		})
	})
	mux.HandleFunc("/decisions", func(w http.ResponseWriter, r *http.Request) {
		since := parseInt64(r.URL.Query().Get("since_ms"))
		sandbox := r.URL.Query().Get("sandbox")
		s.decMu.Lock()
		out := make([]Decision, 0, len(s.decisions))
		for _, d := range s.decisions {
			if d.TS >= since && (sandbox == "" || d.Sandbox == sandbox) {
				out = append(out, d)
			}
		}
		s.decMu.Unlock()
		jsonResponse(w, out)
	})
	mux.HandleFunc("/dns_decisions", func(w http.ResponseWriter, r *http.Request) {
		since := parseInt64(r.URL.Query().Get("since_ms"))
		sandbox := r.URL.Query().Get("sandbox")
		s.dnsMu.Lock()
		out := make([]DNSDecision, 0, len(s.dnsDecisions))
		for _, d := range s.dnsDecisions {
			if d.TS >= since && (sandbox == "" || d.Sandbox == sandbox) {
				out = append(out, d)
			}
		}
		s.dnsMu.Unlock()
		jsonResponse(w, out)
	})
	mux.HandleFunc("/bindings", func(w http.ResponseWriter, r *http.Request) {
		s.bindMu.Lock()
		out := map[string]int64{}
		for k, v := range s.bindings {
			if v.After(time.Now()) {
				out[k] = v.UnixMilli()
			}
		}
		s.bindMu.Unlock()
		jsonResponse(w, out)
	})
	mux.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		if err := s.reload(*cfgPath); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/policy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var p PolicyCfg
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		s.setPolicy(p)
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/flush", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		var body struct {
			Client string `json:"client"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Client == "" {
			http.Error(w, "bad request", 400)
			return
		}
		s.bindMu.Lock()
		n := 0
		for k := range s.bindings {
			if strings.HasPrefix(k, body.Client+"|") {
				delete(s.bindings, k)
				n++
			}
		}
		s.bindMu.Unlock()
		fmt.Fprintf(w, "flushed %d\n", n)
	})
	mux.HandleFunc("/reset_events", func(w http.ResponseWriter, r *http.Request) {
		s.decMu.Lock()
		s.decisions = nil
		s.decMu.Unlock()
		s.dnsMu.Lock()
		s.dnsDecisions = nil
		s.dnsMu.Unlock()
		fmt.Fprintln(w, "ok")
	})
	// simple pprof-free RSS/debug info
	mux.HandleFunc("/proc_status", func(w http.ResponseWriter, r *http.Request) {
		b, _ := os.ReadFile("/proc/self/status")
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "VmRSS") || strings.HasPrefix(line, "Threads") {
				fmt.Fprintln(w, line)
			}
		}
	})

	apiListen := s.config().APIListen
	log.Printf("egressd api on %s", apiListen)
	if err := http.ListenAndServe(apiListen, mux); err != nil {
		log.Fatalf("api: %v", err)
	}
}

func parseInt64(s string) int64 {
	if s == "" {
		return 0
	}
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

func jsonResponse(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.Encode(v)
}

var _ = io.Discard
var _ = sort.Strings
