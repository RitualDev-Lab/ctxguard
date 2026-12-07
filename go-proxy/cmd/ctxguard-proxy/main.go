package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/RitualDev-Lab/ctxguard/go-proxy/internal/align"
)

func main() {
	listenAddr := flag.String("listen", ":4871", "HTTP listen address")
	upstreamRaw := flag.String("upstream", envOr("CTXGUARD_UPSTREAM_URL", "https://api.anthropic.com"), "Upstream LLM API base URL")
	prefixAlign := flag.Bool("prefix-align", true, "Deterministically sort tools and inject cache_control breakpoints")
	redactSecrets := flag.Bool("redact", true, "Redact credentials and tokens before forwarding")
	flag.Parse()

	upstreamURL, err := url.Parse(strings.TrimRight(*upstreamRaw, "/"))
	if err != nil {
		log.Fatalf("invalid upstream URL: %v", err)
	}

	registry := align.NewMetricsRegistry(3.0)
	auditSecret := envOr("CTXGUARD_AUDIT_SECRET", "ctxguard-local-dev-hmac-key")
	client := &http.Client{Timeout: 120 * time.Second}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":               true,
			"engine":           "ctxguard-go-proxy",
			"prefix_alignment": *prefixAlign,
			"redact_secrets":   *redactSecrets,
			"upstream":         upstreamURL.String(),
		})
	})

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = io.WriteString(w, registry.PrometheusText())
	})

	mux.HandleFunc("/api/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(registry.Snapshot())
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "failed reading body", http.StatusBadRequest)
			return
		}
		_ = r.Body.Close()

		userID := r.Header.Get("X-CtxGuard-User")
		if userID == "" {
			userID = r.Header.Get("X-User-Id")
		}
		if userID == "" {
			userID = "proxy-client"
		}

		outbound := bodyBytes
		var stats align.PayloadStats
		var auditSig string
		if r.Method == http.MethodPost && strings.HasPrefix(strings.TrimSpace(string(bodyBytes)), "{") {
			if aligned, st, aErr := align.AlignAndRedactPayload(bodyBytes, *prefixAlign, *redactSecrets); aErr == nil {
				outbound = aligned
				stats = st
				auditSig = registry.Record(userID, stats, auditSecret)
			}
		}

		target := *upstreamURL
		target.Path = strings.TrimRight(upstreamURL.Path, "/") + r.URL.Path
		target.RawQuery = r.URL.RawQuery

		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(outbound))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		for k, vals := range r.Header {
			if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vals {
				upReq.Header.Add(k, v)
			}
		}

		upRes, err := client.Do(upReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer upRes.Body.Close()

		for k, vals := range upRes.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		if stats.RawTokens > 0 {
			w.Header().Set("X-CtxGuard-Saved-Tokens", strconv.Itoa(stats.SavedTokens))
			w.Header().Set("X-CtxGuard-Audit-HMAC", auditSig)
		}
		w.WriteHeader(upRes.StatusCode)
		_, _ = io.Copy(w, upRes.Body)
	})

	log.Printf("ctxguard Go LLM reverse proxy listening on %s -> %s", *listenAddr, upstreamURL.String())
	if err := http.ListenAndServe(*listenAddr, mux); err != nil {
		log.Fatal(err)
	}
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}
