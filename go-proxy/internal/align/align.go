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

var (
	assignedSecretRE   = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])([A-Za-z0-9_-]{3,128})(?:\\?['"])?\s*[:=]\s*(?:\\?['"])?([A-Za-z0-9+/_=-]{20,})`)
	secretKeySegmentRE = regexp.MustCompile(`(?:^|[_-])(?:secret|token|api[_-]?key|auth[_-]?key|access[_-]?key|password|passwd|credentials?)(?:$|[_-])`)
)

func shannonEntropy(input string) float64 {
	if input == "" {
		return 0
	}
	freq := make(map[rune]int)
	total := 0
	for _, ch := range input {
		freq[ch]++
		total++
	}
	var entropy float64
	n := float64(total)
	for _, c := range freq {
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return math.Round(entropy*1000) / 1000
}

func isSecretKeyName(key string) bool {
	var b strings.Builder
	b.Grow(len(key) + 4)
	prevLowerOrDigit := false
	for _, ch := range key {
		if ch >= 'A' && ch <= 'Z' && prevLowerOrDigit {
			b.WriteByte('_')
		}
		if ch >= 'A' && ch <= 'Z' {
			b.WriteRune(ch + ('a' - 'A'))
		} else {
			b.WriteRune(ch)
		}
		prevLowerOrDigit = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
	}
	return secretKeySegmentRE.MatchString(b.String())
}

func hasMixedCharset(val string) bool {
	var hasUpper, hasLower, hasDigit bool
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		} else if c >= 'a' && c <= 'z' {
			hasLower = true
		} else if c >= '0' && c <= '9' {
			hasDigit = true
		}
	}
	return (hasUpper && hasLower) || ((hasUpper || hasLower) && hasDigit)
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
	FoldedBlocks           int      `json:"folded_blocks"`
	ImagesScanned          int      `json:"images_scanned"`
	ImagesDeduped          int      `json:"images_deduped"`
	ExifBytesStripped      int      `json:"exif_bytes_stripped"`
	OversizedImages        int      `json:"oversized_images"`
	TombstonedBlocks       int      `json:"tombstoned_blocks"`
	HistoryTokensReclaimed int      `json:"history_tokens_reclaimed"`
	SystemHash             string   `json:"system_hash"`
	ToolsHash              string   `json:"tools_hash"`
}

// ProviderUsage captures exact upstream Anthropic/OpenAI cache & token counters.
type ProviderUsage struct {
	InputTokens         int64 `json:"input_tokens"`
	OutputTokens        int64 `json:"output_tokens"`
	CacheReadTokens     int64 `json:"cache_read_input_tokens"`
	CacheCreationTokens int64 `json:"cache_creation_input_tokens"`
}

// TurnEvent represents a live SSE waterfall event emitted per request.
type TurnEvent struct {
	Timestamp           string `json:"timestamp"`
	UserID              string `json:"user_id"`
	SessionID           string `json:"session_id"`
	Command             string `json:"command"`
	RawTokens           int    `json:"raw_tokens"`
	KeptTokens          int    `json:"kept_tokens"`
	SavedTokens         int    `json:"saved_tokens"`
	CacheReadTokens     int64  `json:"provider_cache_read_tokens"`
	CacheCreationTokens int64  `json:"provider_cache_creation_tokens"`
	CacheMissReason     string `json:"cache_miss_reason,omitempty"`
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

	var entropyReplacements []string
	seenVals := map[string]struct{}{}
	for _, sub := range assignedSecretRE.FindAllStringSubmatch(out, -1) {
		if len(sub) < 3 {
			continue
		}
		keyName, val := sub[1], sub[2]
		if !isSecretKeyName(keyName) {
			continue
		}
		if strings.HasPrefix(val, "[REDACTED:") || strings.HasPrefix(val, "<<CTX_SECRET_") {
			continue
		}
		if shannonEntropy(val) >= 3.5 && hasMixedCharset(val) {
			if _, ok := seenVals[val]; !ok {
				seenVals[val] = struct{}{}
				entropyReplacements = append(entropyReplacements, val)
			}
		}
	}
	for _, secretVal := range entropyReplacements {
		if count := strings.Count(out, secretVal); count > 0 {
			out = strings.ReplaceAll(out, secretVal, "[REDACTED:high_entropy_secret]")
			total += count
			seen["high_entropy_secret"] = struct{}{}
		}
	}

	types := make([]string, 0, len(seen))
	for k := range seen {
		types = append(types, k)
	}
	sort.Strings(types)
	return out, total, types
}

func sha256ShortJSON(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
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

	seenImages := map[string]int{}
	if msgs, ok := doc["messages"].([]any); ok {
		ApplySlidingHistoryWindow(msgs, 6, 360, prefixAlign, &stats)
		for msgIdx, item := range msgs {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			isToolRole := msg["role"] == "tool"
			switch content := msg["content"].(type) {
			case string:
				msg["content"] = recordRedact(content, isToolRole)
			case []any:
				for pIdx, partItem := range content {
					part, ok := partItem.(map[string]any)
					if !ok {
						continue
					}
					part = GuardImagePart(part, msgIdx, seenImages, &stats)
					isToolResult := part["type"] == "tool_result"
					if txt, ok := part["content"].(string); ok {
						part["content"] = recordRedact(txt, isToolResult)
					}
					if txt, ok := part["text"].(string); ok && part["type"] != "image" {
						part["text"] = recordRedact(txt, isToolResult)
					}
					content[pIdx] = part
				}
			}
		}
	}

	stats.SystemHash = sha256ShortJSON(doc["system"])
	stats.ToolsHash = sha256ShortJSON(doc["tools"])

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

// ExtractUsageFromJSONChunk extracts Anthropic or OpenAI usage counters from an SSE or JSON payload.
func ExtractUsageFromJSONChunk(raw []byte, usage *ProviderUsage) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	var candidates []map[string]any
	if msg, ok := obj["message"].(map[string]any); ok {
		if u, ok := msg["usage"].(map[string]any); ok {
			candidates = append(candidates, u)
		}
	}
	if u, ok := obj["usage"].(map[string]any); ok {
		candidates = append(candidates, u)
	}
	for _, u := range candidates {
		if v, ok := asInt64(u["input_tokens"]); ok {
			usage.InputTokens = v
		}
		if v, ok := asInt64(u["output_tokens"]); ok {
			usage.OutputTokens = v
		}
		if v, ok := asInt64(u["cache_read_input_tokens"]); ok {
			usage.CacheReadTokens = v
		}
		if v, ok := asInt64(u["cache_creation_input_tokens"]); ok {
			usage.CacheCreationTokens = v
		}
		if v, ok := asInt64(u["prompt_tokens"]); ok {
			usage.InputTokens = v
		}
		if v, ok := asInt64(u["completion_tokens"]); ok {
			usage.OutputTokens = v
		}
		if details, ok := u["prompt_tokens_details"].(map[string]any); ok {
			if v, ok := asInt64(details["cached_tokens"]); ok {
				usage.CacheReadTokens = v
			}
		}
	}
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}

type prefixState struct {
	systemHash string
	toolsHash  string
	turns      int64
}

// UserBreakdown aggregates savings, provider cache-read tokens, and USD metrics per user.
type UserBreakdown struct {
	UserID              string  `json:"user_id"`
	Events              int64   `json:"events"`
	RawTokens           int64   `json:"raw_tokens"`
	KeptTokens          int64   `json:"kept_tokens"`
	SavedTokens         int64   `json:"saved_tokens"`
	CacheReadTokens     int64   `json:"provider_cache_read_tokens"`
	CacheCreationTokens int64   `json:"provider_cache_creation_tokens"`
	EstimatedUSDSaved   float64 `json:"estimated_usd_saved"`
}

// MetricsRegistry tracks multi-user OpenTelemetry/Prometheus proxy counters & prefix fingerprints safely.
type MetricsRegistry struct {
	mu               sync.Mutex
	pricePerMillion  float64
	totalEvents      int64
	totalRaw         int64
	totalKept        int64
	totalSaved       int64
	totalRedactions  int64
	totalBreakpoints int64
	totalCacheRead   int64
	totalCacheCreate int64
	totalProvInput   int64
	totalProvOutput  int64
	byUser           map[string]*UserBreakdown
	sessionPrefixes  map[string]*prefixState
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
		sessionPrefixes: map[string]*prefixState{},
		lastHMAC:        strings.Repeat("0", 64),
	}
}

func (r *MetricsRegistry) Record(userID, sessionID, command string, s PayloadStats, usage ProviderUsage, secret string) (string, TurnEvent) {
	if userID == "" {
		userID = "proxy-client"
	}
	if sessionID == "" {
		sessionID = userID
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	missReason := ""
	prev, hasPrev := r.sessionPrefixes[sessionID]
	if usage.CacheReadTokens == 0 {
		if !hasPrev || prev.turns == 0 {
			if usage.CacheCreationTokens > 0 {
				missReason = "first_turn_warmup"
			}
		} else if prev.systemHash != s.SystemHash {
			missReason = "system_prompt_mutated"
		} else if prev.toolsHash != s.ToolsHash {
			missReason = "tools_schema_mutated"
		} else if usage.InputTokens > 0 || usage.CacheCreationTokens > 0 {
			missReason = "upstream_cache_miss"
		}
	}
	turns := int64(1)
	if hasPrev {
		turns = prev.turns + 1
	}
	r.sessionPrefixes[sessionID] = &prefixState{
		systemHash: s.SystemHash,
		toolsHash:  s.ToolsHash,
		turns:      turns,
	}

	r.totalEvents++
	r.totalRaw += int64(s.RawTokens)
	r.totalKept += int64(s.KeptTokens)
	r.totalSaved += int64(s.SavedTokens)
	r.totalRedactions += int64(s.RedactionsCount)
	r.totalBreakpoints += int64(s.BreakpointsInjected)
	r.totalCacheRead += usage.CacheReadTokens
	r.totalCacheCreate += usage.CacheCreationTokens
	r.totalProvInput += usage.InputTokens
	r.totalProvOutput += usage.OutputTokens

	u, ok := r.byUser[userID]
	if !ok {
		u = &UserBreakdown{UserID: userID}
		r.byUser[userID] = u
	}
	u.Events++
	u.RawTokens += int64(s.RawTokens)
	u.KeptTokens += int64(s.KeptTokens)
	u.SavedTokens += int64(s.SavedTokens)
	u.CacheReadTokens += usage.CacheReadTokens
	u.CacheCreationTokens += usage.CacheCreationTokens
	u.EstimatedUSDSaved += (float64(s.SavedTokens) / 1_000_000.0) * r.pricePerMillion

	r.auditSeq++
	now := time.Now().UTC().Format(time.RFC3339)
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d|%s|%s|%d|%d|%s", r.auditSeq, now, userID, s.RawTokens, s.KeptTokens, r.lastHMAC)
	r.lastHMAC = hex.EncodeToString(mac.Sum(nil))

	ev := TurnEvent{
		Timestamp:           now,
		UserID:              userID,
		SessionID:           sessionID,
		Command:             command,
		RawTokens:           s.RawTokens,
		KeptTokens:          s.KeptTokens,
		SavedTokens:         s.SavedTokens,
		CacheReadTokens:     usage.CacheReadTokens,
		CacheCreationTokens: usage.CacheCreationTokens,
		CacheMissReason:     missReason,
	}
	return r.lastHMAC, ev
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
	b.WriteString("# TYPE ctxguard_provider_cache_read_tokens_total counter\n")
	fmt.Fprintf(&b, "ctxguard_provider_cache_read_tokens_total %d\n", r.totalCacheRead)
	b.WriteString("# TYPE ctxguard_provider_cache_creation_tokens_total counter\n")
	fmt.Fprintf(&b, "ctxguard_provider_cache_creation_tokens_total %d\n", r.totalCacheCreate)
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
	promptTotal := r.totalCacheRead + r.totalCacheCreate + r.totalProvInput
	hitPct := 0.0
	if promptTotal > 0 {
		hitPct = math.Round((float64(r.totalCacheRead)/float64(promptTotal))*1000) / 10
	}
	return map[string]any{
		"total_events":                   r.totalEvents,
		"total_raw_tokens":               r.totalRaw,
		"total_kept_tokens":              r.totalKept,
		"total_saved_tokens":             r.totalSaved,
		"total_redactions":               r.totalRedactions,
		"total_breakpoints":              r.totalBreakpoints,
		"provider_cache_read_tokens":     r.totalCacheRead,
		"provider_cache_creation_tokens": r.totalCacheCreate,
		"provider_input_tokens":          r.totalProvInput,
		"provider_output_tokens":         r.totalProvOutput,
		"cache_hit_ratio_pct":            hitPct,
		"estimated_usd_saved":            (float64(r.totalSaved) / 1_000_000.0) * r.pricePerMillion,
		"audit_chain_seq":                r.auditSeq,
		"by_user":                        users,
	}
}
