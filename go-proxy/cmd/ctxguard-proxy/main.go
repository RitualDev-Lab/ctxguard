package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RitualDev-Lab/ctxguard/go-proxy/internal/align"
)

type sseBroker struct {
	mu      sync.Mutex
	clients map[chan []byte]struct{}
}

func newSseBroker() *sseBroker {
	return &sseBroker{clients: make(map[chan []byte]struct{})}
}

func (b *sseBroker) subscribe() chan []byte {
	ch := make(chan []byte, 32)
	b.mu.Lock()
	b.clients[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *sseBroker) unsubscribe(ch chan []byte) {
	b.mu.Lock()
	delete(b.clients, ch)
	close(ch)
	b.mu.Unlock()
}

func (b *sseBroker) publish(payload []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.clients {
		select {
		case ch <- payload:
		default:
		}
	}
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:4871", "HTTP listen address")
	upstreamRaw := flag.String("upstream", envOr("CTXGUARD_UPSTREAM_URL", "https://api.anthropic.com"), "Upstream LLM API base URL")
	upstreamsRaw := flag.String("upstreams", envOr("CTXGUARD_UPSTREAM_POOL", ""), "Comma-separated primary KV-cache node URLs for sticky routing")
	fastUpstream := flag.String("fast-upstream", envOr("CTXGUARD_FAST_UPSTREAM", ""), "Optional fast/cheap upstream URL for summarization/indexing")
	fastModel := flag.String("fast-model", envOr("CTXGUARD_FAST_MODEL", "claude-3-5-haiku-latest"), "Model override for background fast tier")
	fallbackRaw := flag.String("fallback-upstreams", envOr("CTXGUARD_FALLBACK_UPSTREAMS", ""), "Comma-separated provider|url|model fallback specs for 429/5xx continuity")
	prefixAlign := flag.Bool("prefix-align", true, "Deterministically sort tools and inject cache_control breakpoints")
	redactSecrets := flag.Bool("redact", true, "Redact credentials and tokens before forwarding")
	flag.Parse()

	pool := []string{strings.TrimRight(*upstreamRaw, "/")}
	if strings.TrimSpace(*upstreamsRaw) != "" {
		pool = strings.Split(*upstreamsRaw, ",")
	}
	routerCfg := align.StickyRouterConfig{
		PrimaryPool:     pool,
		FastUpstreamURL: *fastUpstream,
		FastModel:       *fastModel,
	}
	var fallbackTargets []align.FallbackTarget
	for _, spec := range strings.Split(*fallbackRaw, ",") {
		parts := strings.Split(strings.TrimSpace(spec), "|")
		if len(parts) >= 3 {
			apiKey := ""
			if len(parts) >= 4 {
				rawKey := strings.TrimSpace(parts[3])
				if strings.HasPrefix(rawKey, "env:") {
					apiKey = strings.TrimSpace(os.Getenv(strings.TrimPrefix(rawKey, "env:")))
				} else {
					apiKey = rawKey
				}
			}
			fallbackTargets = append(fallbackTargets, align.FallbackTarget{
				Provider:    strings.TrimSpace(parts[0]),
				UpstreamURL: strings.TrimRight(strings.TrimSpace(parts[1]), "/"),
				Model:       strings.TrimSpace(parts[2]),
				APIKey:      apiKey,
			})
		}
	}

	upstreamURL, err := url.Parse(strings.TrimRight(*upstreamRaw, "/"))
	if err != nil {
		log.Fatalf("invalid upstream URL: %v", err)
	}

	registry := align.NewMetricsRegistry(3.0)
	broker := newSseBroker()
	auditSecret := resolveAuditSecret()
	maxBodyBytes := resolveMaxBodyBytes()
	client := &http.Client{Timeout: 120 * time.Second}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":               true,
			"engine":           "ctxguard-go-proxy",
			"prefix_alignment": *prefixAlign,
			"redact_secrets":   *redactSecrets,
			"sse_streaming":    true,
			"upstream":         upstreamURL.String(),
		})
	})

	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		initBytes, _ := json.Marshal(map[string]any{"summary": registry.Snapshot()})
		_, _ = w.Write([]byte("data: "))
		_, _ = w.Write(initBytes)
		_, _ = w.Write([]byte("\n\n"))
		flusher.Flush()

		ch := broker.subscribe()
		defer broker.unsubscribe(ch)

		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-ch:
				_, _ = w.Write([]byte("data: "))
				_, _ = w.Write(msg)
				_, _ = w.Write([]byte("\n\n"))
				flusher.Flush()
			}
		}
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
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "failed reading body", http.StatusBadRequest)
			return
		}
		_ = r.Body.Close()

		userID := firstNonEmpty(r.Header.Get("X-CtxGuard-User"), r.Header.Get("X-User-Id"), "proxy-client")
		sessionID := firstNonEmpty(r.Header.Get("X-CtxGuard-Session"), r.Header.Get("X-Session-Id"), userID)

		outbound := bodyBytes
		var stats align.PayloadStats
		hasStats := false
		var parsedDoc map[string]any
		if r.Method == http.MethodPost && strings.HasPrefix(strings.TrimSpace(string(bodyBytes)), "{") {
			if aligned, st, aErr := align.AlignAndRedactPayload(bodyBytes, *prefixAlign, *redactSecrets); aErr == nil {
				outbound = aligned
				stats = st
				hasStats = true
				_ = json.Unmarshal(aligned, &parsedDoc)
			}
		}

		decision := align.ResolveCacheAwareRoute(sessionID, parsedDoc, r.Header, routerCfg)
		if decision.Tier == "fast" && decision.TargetModel != "" && parsedDoc != nil {
			parsedDoc["model"] = decision.TargetModel
			if reEncoded, mErr := json.Marshal(parsedDoc); mErr == nil {
				outbound = reEncoded
			}
		}

		chosenURL, pErr := url.Parse(decision.UpstreamURL)
		if pErr != nil {
			chosenURL = upstreamURL
		}
		target := *chosenURL
		target.Path = strings.TrimRight(chosenURL.Path, "/") + r.URL.Path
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
		failoverUsed := false
		failoverProvider := ""
		if len(fallbackTargets) > 0 && parsedDoc != nil && (err != nil || align.IsRetryableFailoverStatus(upRes.StatusCode)) {
			if upRes != nil {
				_ = upRes.Body.Close()
				upRes = nil
			}
			canon := align.BuildCanonicalSessionState(sessionID, parsedDoc)
			for _, fb := range fallbackTargets {
				fbPath, fbBody := align.TranslateCanonicalToProvider(canon, fb)
				if fbBytes, mErr := json.Marshal(fbBody); mErr == nil {
					if fbURL, fpErr := url.Parse(fb.UpstreamURL); fpErr == nil {
						fbTarget := *fbURL
						fbTarget.Path = strings.TrimRight(fbURL.Path, "/") + fbPath
						if fbReq, frErr := http.NewRequestWithContext(r.Context(), http.MethodPost, fbTarget.String(), bytes.NewReader(fbBytes)); frErr == nil {
							fbReq.Header.Set("Content-Type", "application/json")
							applyFallbackAuthHeaders(fbReq.Header, r.Header, fb)
							if candRes, cErr := client.Do(fbReq); cErr == nil {
								if align.IsRetryableFailoverStatus(candRes.StatusCode) {
									if upRes != nil {
										_ = upRes.Body.Close()
									}
									upRes = candRes
									err = nil
									failoverUsed = true
									failoverProvider = fb.Provider
									continue
								}
								if upRes != nil {
									_ = upRes.Body.Close()
								}
								upRes = candRes
								err = nil
								failoverUsed = true
								failoverProvider = fb.Provider
								break
							}
						}
					}
				}
			}
		}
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
		w.Header().Set("X-CtxGuard-Sticky-Node", decision.UpstreamURL)
		w.Header().Set("X-CtxGuard-Route-Tier", decision.Tier)
		if failoverUsed {
			w.Header().Set("X-CtxGuard-Failover-Used", "true")
			w.Header().Set("X-CtxGuard-Failover-Provider", failoverProvider)
		}
		if hasStats {
			w.Header().Set("X-CtxGuard-Saved-Tokens", strconv.Itoa(stats.SavedTokens))
			w.Header().Set("X-CtxGuard-Redactions", strconv.Itoa(stats.RedactionsCount))
		}
		w.WriteHeader(upRes.StatusCode)

		var usage align.ProviderUsage
		ct := upRes.Header.Get("Content-Type")
		if strings.Contains(ct, "text/event-stream") {
			flusher, hasFlush := w.(http.Flusher)
			reader := bufio.NewReader(upRes.Body)
			for {
				line, readErr := reader.ReadBytes('\n')
				if len(line) > 0 {
					_, _ = w.Write(line)
					if hasFlush {
						flusher.Flush()
					}
					trimmed := strings.TrimSpace(string(line))
					if strings.HasPrefix(trimmed, "data:") {
						jsonStr := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
						if jsonStr != "" && jsonStr != "[DONE]" {
							align.ExtractUsageFromJSONChunk([]byte(jsonStr), &usage)
						}
					}
				}
				if readErr != nil {
					break
				}
			}
		} else {
			resBytes, _ := io.ReadAll(upRes.Body)
			_, _ = w.Write(resBytes)
			if strings.Contains(ct, "application/json") {
				align.ExtractUsageFromJSONChunk(resBytes, &usage)
			}
		}

		if hasStats {
			_, ev := registry.Record(userID, sessionID, "proxy:"+r.URL.Path, stats, usage, auditSecret)
			if msg, mErr := json.Marshal(map[string]any{"event": ev, "summary": registry.Snapshot()}); mErr == nil {
				broker.publish(msg)
			}
		}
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

func resolveMaxBodyBytes() int64 {
	const defaultLimit int64 = 10 << 20
	if raw := strings.TrimSpace(os.Getenv("CTXGUARD_MAX_BODY_BYTES")); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return defaultLimit
}

func resolveAuditSecret() string {
	if s := strings.TrimSpace(os.Getenv("CTXGUARD_AUDIT_SECRET")); s != "" {
		return s
	}
	secretPath := filepath.Join(".ctxguard", ".secret")
	if b, err := os.ReadFile(secretPath); err == nil {
		if trimmed := strings.TrimSpace(string(b)); trimmed != "" {
			return trimmed
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("failed to generate CSPRNG audit secret: %v", err)
	}
	generated := hex.EncodeToString(buf)
	if err := os.MkdirAll(filepath.Dir(secretPath), 0o700); err == nil {
		if f, err := os.OpenFile(secretPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.WriteString(generated + "\n")
			_ = f.Close()
			return generated
		}
		if b, err := os.ReadFile(secretPath); err == nil {
			if trimmed := strings.TrimSpace(string(b)); trimmed != "" {
				return trimmed
			}
		}
	}
	return generated
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func applyFallbackAuthHeaders(dst, src http.Header, fb align.FallbackTarget) {
	prov := strings.ToLower(strings.TrimSpace(fb.Provider))
	if prov == "anthropic" {
		if key := src.Get("X-Api-Key"); key != "" {
			dst.Set("X-Api-Key", key)
		}
		if ver := src.Get("Anthropic-Version"); ver != "" {
			dst.Set("Anthropic-Version", ver)
		}
	}
	if auth := src.Get("Authorization"); auth != "" && (prov == "openai" || prov == "ollama") {
		dst.Set("Authorization", auth)
	}
	apiKey := strings.TrimSpace(fb.APIKey)
	if apiKey == "" {
		switch prov {
		case "openai":
			apiKey = strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
		case "gemini":
			apiKey = strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
		case "anthropic":
			apiKey = strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
		}
	}
	if apiKey == "" {
		return
	}
	switch prov {
	case "anthropic":
		dst.Set("X-Api-Key", apiKey)
	case "openai", "ollama":
		dst.Set("Authorization", "Bearer "+apiKey)
	case "gemini":
		dst.Set("X-Goog-Api-Key", apiKey)
	}
}
