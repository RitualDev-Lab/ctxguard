package align

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
}

var secretRules = []secretRule{
	{name: "pem_private_key", re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
	{name: "aws_access_key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "github_token", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b`)},
	{name: "pypi_token", re: regexp.MustCompile(`\bpypi-Ag[A-Za-z0-9_-]{20,}\b`)},
	{name: "anthropic_key", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{16,}\b`)},
	{name: "openai_key", re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b`)},
	{name: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{name: "bearer_header", re: regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{16,}`)},
	{name: "db_uri_password", re: regexp.MustCompile(`\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:[^@\s]+@`)},
}

// PayloadStats records the prefix alignment & redaction impact of a proxy request.
type PayloadStats struct {
	RawTokens           int      `json:"raw_tokens"`
	KeptTokens          int      `json:"kept_tokens"`
	SavedTokens         int      `json:"saved_tokens"`
	RedactionsCount     int      `json:"redactions_count"`
	RedactedTypes       []string `json:"redacted_types"`
	BreakpointsInjected int      `json:"breakpoints_injected"`
	ToolsSorted         int      `json:"tools_sorted"`
	FoldedBlocks        int      `json:"folded_blocks"`
}

// EstimateTokens estimates token counts deterministically (~3.8 chars/token).
func EstimateTokens(text string) int {
	if text == "" {
		return 0
	}
	return int(math.Max(1, math.Ceil(float64(len(text))/3.8)))
}

// RedactSecrets masks credentials and tokens before prompt ingestion.
func RedactSecrets(input string) (string, int, []string) {
	out := input
	total := 0
	seen := map[string]struct{}{}

	for _, rule := range secretRules {
		matches := rule.re.FindAllString(out, -1)
		if len(matches) == 0 {
			continue
		}
		total += len(matches)
		seen[rule.name] = struct{}{}
		placeholder := fmt.Sprintf("[REDACTED:%s]", rule.name)
		if rule.name == "bearer_header" {
			placeholder = "Bearer [REDACTED:bearer_header]"
		}
		out = rule.re.ReplaceAllString(out, placeholder)
	}

	types := make([]string, 0, len(seen))
	for k := range seen {
		types = append(types, k)
	}
	sort.Strings(types)
	return out, total, types
}

func foldOversizedText(s string) (string, bool) {
	const limit = 4500
	if len(s) <= limit {
		return s, false
	}
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if len(lines) <= 24 {
		return s[:limit] + fmt.Sprintf("\n... [ctxguard-go: truncated %d chars]", len(s)-limit), true
	}
	head := strings.Join(lines[:12], "\n")
	tail := strings.Join(lines[len(lines)-10:], "\n")
	return fmt.Sprintf("%s\n... [ctxguard-go: collapsed %d middle lines] ...\n%s", head, len(lines)-22, tail), true
}

func toolSortKey(raw any) string {
	m, ok := raw.(map[string]any)
	if !ok {
		return ""
	}
	if name, ok := m["name"].(string); ok {
		return name
	}
	if fn, ok := m["function"].(map[string]any); ok {
		if name, ok := fn["name"].(string); ok {
			return name
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// AlignAndRedactPayload enforces deterministic tool ordering, cache_control breakpoints,
// oversized tool_result folding, and secret redaction on Anthropic/OpenAI JSON payloads.
func AlignAndRedactPayload(body []byte, prefixAlign bool, redact bool) ([]byte, PayloadStats, error) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return body, PayloadStats{}, err
	}

	stats := PayloadStats{
		RawTokens: EstimateTokens(string(body)),
	}
	typeSet := map[string]struct{}{}
	recordRedact := func(text string, fold bool) string {
		current := text
		if redact {
			clean, count, types := RedactSecrets(current)
			stats.RedactionsCount += count
			for _, t := range types {
				typeSet[t] = struct{}{}
			}
			current = clean
		}
		if fold {
			if folded, ok := foldOversizedText(current); ok {
				stats.FoldedBlocks++
				current = folded
			}
		}
		return current
	}

	if tools, ok := doc["tools"].([]any); ok && len(tools) > 0 {
		stats.ToolsSorted = len(tools)
		if prefixAlign {
			sort.SliceStable(tools, func(i, j int) bool {
				return toolSortKey(tools[i]) < toolSortKey(tools[j])
			})
			if last, ok := tools[len(tools)-1].(map[string]any); ok {
				if _, hasCC := last["cache_control"]; !hasCC {
					if _, hasInputSchema := last["input_schema"]; hasInputSchema {
						last["cache_control"] = map[string]any{"type": "ephemeral"}
						stats.BreakpointsInjected++
					}
				}
			}
			doc["tools"] = tools
		}
	}

	switch sysVal := doc["system"].(type) {
	case string:
		cleanSys := recordRedact(sysVal, false)
		if prefixAlign && len(cleanSys) >= 256 {
			doc["system"] = []any{
				map[string]any{
					"type":          "text",
					"text":          cleanSys,
					"cache_control": map[string]any{"type": "ephemeral"},
				},
			}
			stats.BreakpointsInjected++
		} else {
			doc["system"] = cleanSys
		}
	case []any:
		for i, blk := range sysVal {
			m, ok := blk.(map[string]any)
			if !ok {
				continue
			}
			if txt, ok := m["text"].(string); ok {
				m["text"] = recordRedact(txt, false)
			}
			if prefixAlign && i == len(sysVal)-1 {
				if _, hasCC := m["cache_control"]; !hasCC {
					m["cache_control"] = map[string]any{"type": "ephemeral"}
					stats.BreakpointsInjected++
				}
			}
		}
	}

	if msgs, ok := doc["messages"].([]any); ok {
		for _, item := range msgs {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			isToolRole := msg["role"] == "tool"
			switch content := msg["content"].(type) {
			case string:
				msg["content"] = recordRedact(content, isToolRole)
			case []any:
				for _, partItem := range content {
					part, ok := partItem.(map[string]any)
					if !ok {
						continue
					}
					isToolResult := part["type"] == "tool_result"
					if txt, ok := part["content"].(string); ok {
						part["content"] = recordRedact(txt, isToolResult)
					}
					if txt, ok := part["text"].(string); ok {
						part["text"] = recordRedact(txt, isToolResult)
					}
				}
			}
		}
	}

	alignedBytes, err := json.Marshal(doc)
	if err != nil {
		return body, stats, err
	}
	stats.KeptTokens = EstimateTokens(string(alignedBytes))
	if stats.RawTokens > stats.KeptTokens {
		stats.SavedTokens = stats.RawTokens - stats.KeptTokens
	}
	for t := range typeSet {
		stats.RedactedTypes = append(stats.RedactedTypes, t)
	}
	sort.Strings(stats.RedactedTypes)

	return alignedBytes, stats, nil
}

// UserBreakdown aggregates savings and USD metrics per user.
type UserBreakdown struct {
	UserID            string  `json:"user_id"`
	Events            int64   `json:"events"`
	RawTokens         int64   `json:"raw_tokens"`
	KeptTokens        int64   `json:"kept_tokens"`
	SavedTokens       int64   `json:"saved_tokens"`
	EstimatedUSDSaved float64 `json:"estimated_usd_saved"`
}

// MetricsRegistry tracks multi-user OpenTelemetry/Prometheus proxy counters safely.
type MetricsRegistry struct {
	mu               sync.Mutex
	pricePerMillion  float64
	totalEvents      int64
	totalRaw         int64
	totalKept        int64
	totalSaved       int64
	totalRedactions  int64
	totalBreakpoints int64
	byUser           map[string]*UserBreakdown
	lastHMAC         string
	auditSeq         int64
}

func NewMetricsRegistry(pricePerMillionUSD float64) *MetricsRegistry {
	if pricePerMillionUSD <= 0 {
		pricePerMillionUSD = 3.0
	}
	return &MetricsRegistry{
		pricePerMillion: pricePerMillionUSD,
		byUser:          map[string]*UserBreakdown{},
		lastHMAC:        strings.Repeat("0", 64),
	}
}

func (r *MetricsRegistry) Record(userID string, s PayloadStats, secret string) string {
	if userID == "" {
		userID = "proxy-client"
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.totalEvents++
	r.totalRaw += int64(s.RawTokens)
	r.totalKept += int64(s.KeptTokens)
	r.totalSaved += int64(s.SavedTokens)
	r.totalRedactions += int64(s.RedactionsCount)
	r.totalBreakpoints += int64(s.BreakpointsInjected)

	u, ok := r.byUser[userID]
	if !ok {
		u = &UserBreakdown{UserID: userID}
		r.byUser[userID] = u
	}
	u.Events++
	u.RawTokens += int64(s.RawTokens)
	u.KeptTokens += int64(s.KeptTokens)
	u.SavedTokens += int64(s.SavedTokens)
	u.EstimatedUSDSaved += (float64(s.SavedTokens) / 1_000_000.0) * r.pricePerMillion

	r.auditSeq++
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d|%s|%s|%d|%d|%s", r.auditSeq, time.Now().UTC().Format(time.RFC3339), userID, s.RawTokens, s.KeptTokens, r.lastHMAC)
	r.lastHMAC = hex.EncodeToString(mac.Sum(nil))
	return r.lastHMAC
}

func (r *MetricsRegistry) PrometheusText() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	totalUSD := (float64(r.totalSaved) / 1_000_000.0) * r.pricePerMillion
	var b strings.Builder
	b.WriteString("# TYPE ctxguard_proxy_requests_total counter\n")
	fmt.Fprintf(&b, "ctxguard_proxy_requests_total %d\n", r.totalEvents)
	b.WriteString("# TYPE ctxguard_proxy_tokens_saved_total counter\n")
	fmt.Fprintf(&b, "ctxguard_proxy_tokens_saved_total %d\n", r.totalSaved)
	b.WriteString("# TYPE ctxguard_proxy_redactions_total counter\n")
	fmt.Fprintf(&b, "ctxguard_proxy_redactions_total %d\n", r.totalRedactions)
	b.WriteString("# TYPE ctxguard_proxy_estimated_usd_saved_total counter\n")
	fmt.Fprintf(&b, "ctxguard_proxy_estimated_usd_saved_total %.6f\n", totalUSD)

	names := make([]string, 0, len(r.byUser))
	for k := range r.byUser {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		u := r.byUser[k]
		fmt.Fprintf(&b, "ctxguard_user_saved_tokens_total{user=%q} %d\n", u.UserID, u.SavedTokens)
	}
	return b.String()
}

func (r *MetricsRegistry) Snapshot() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()

	users := make([]UserBreakdown, 0, len(r.byUser))
	for _, u := range r.byUser {
		users = append(users, *u)
	}
	sort.Slice(users, func(i, j int) bool {
		return users[i].SavedTokens > users[j].SavedTokens
	})
	return map[string]any{
		"total_events":        r.totalEvents,
		"total_raw_tokens":    r.totalRaw,
		"total_kept_tokens":   r.totalKept,
		"total_saved_tokens":  r.totalSaved,
		"total_redactions":    r.totalRedactions,
		"total_breakpoints":   r.totalBreakpoints,
		"estimated_usd_saved": (float64(r.totalSaved) / 1_000_000.0) * r.pricePerMillion,
		"audit_chain_seq":     r.auditSeq,
		"by_user":             users,
	}
}
