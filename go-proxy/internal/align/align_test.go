package align

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAlignSortsToolsAndInjectsCacheControl(t *testing.T) {
	systemPrompt := strings.Repeat("You are an enterprise engineering agent following strict guidelines. ", 8)
	raw := map[string]any{
		"model":  "claude-sonnet-4-5",
		"system": systemPrompt,
		"tools": []any{
			map[string]any{"name": "z_tool", "input_schema": map[string]any{"type": "object"}},
			map[string]any{"name": "a_tool", "input_schema": map[string]any{"type": "object"}},
		},
		"messages": []any{
			map[string]any{"role": "user", "content": "Hello world"},
		},
	}
	rawBytes, _ := json.Marshal(raw)
	outBytes, stats, err := AlignAndRedactPayload(rawBytes, true, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if stats.ToolsSorted != 2 {
		t.Fatalf("expected ToolsSorted=2, got %d", stats.ToolsSorted)
	}
	if stats.BreakpointsInjected < 2 {
		t.Fatalf("expected >=2 cache_control breakpoints, got %d", stats.BreakpointsInjected)
	}

	var parsed map[string]any
	if err := json.Unmarshal(outBytes, &parsed); err != nil {
		t.Fatalf("invalid output json: %v", err)
	}
	tools := parsed["tools"].([]any)
	first := tools[0].(map[string]any)
	second := tools[1].(map[string]any)
	if first["name"] != "a_tool" || second["name"] != "z_tool" {
		t.Fatalf("tools not deterministically sorted: %v, %v", first["name"], second["name"])
	}
	if _, ok := second["cache_control"]; !ok {
		t.Fatalf("expected cache_control on last sorted tool")
	}
}

func TestAlignRedactsSecretsAndFoldsToolResults(t *testing.T) {
	bigLog := strings.Repeat("INFO ok test passed\n", 320)
	raw := map[string]any{
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{
						"type":    "tool_result",
						"content": "ghp_1234567890abcdef1234567890abcdef1234\n" + bigLog,
					},
				},
			},
		},
	}
	rawBytes, _ := json.Marshal(raw)
	outBytes, stats, err := AlignAndRedactPayload(rawBytes, true, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	outStr := string(outBytes)
	if strings.Contains(outStr, "ghp_1234567890") {
		t.Fatalf("secret leaked into aligned payload")
	}
	if !strings.Contains(outStr, "[REDACTED:github_token]") {
		t.Fatalf("expected redacted placeholder in payload")
	}
	if stats.RedactionsCount != 1 || stats.FoldedBlocks != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestExtractUsageAndCacheMissAttribution(t *testing.T) {
	var usage ProviderUsage
	ExtractUsageFromJSONChunk([]byte(`{"type":"message_start","message":{"usage":{"input_tokens":400,"cache_creation_input_tokens":1200,"cache_read_input_tokens":0}}}`), &usage)
	ExtractUsageFromJSONChunk([]byte(`{"type":"message_delta","usage":{"output_tokens":95,"cache_read_input_tokens":0}}`), &usage)

	if usage.CacheCreationTokens != 1200 || usage.OutputTokens != 95 {
		t.Fatalf("unexpected extracted usage: %+v", usage)
	}

	reg := NewMetricsRegistry(3.0)
	sig, ev1 := reg.Record("alice", "s1", "/v1/messages", PayloadStats{
		RawTokens: 2000, KeptTokens: 1600, SavedTokens: 400, SystemHash: "sysA", ToolsHash: "toolsA",
	}, usage, "test-secret")
	if len(sig) != 64 {
		t.Fatalf("expected 64-char sha256 hmac, got %d", len(sig))
	}
	if ev1.CacheMissReason != "first_turn_warmup" {
		t.Fatalf("expected first_turn_warmup, got %s", ev1.CacheMissReason)
	}

	_, ev2 := reg.Record("alice", "s1", "/v1/messages", PayloadStats{
		RawTokens: 2000, KeptTokens: 1600, SavedTokens: 400, SystemHash: "sysB", ToolsHash: "toolsA",
	}, usage, "test-secret")
	if ev2.CacheMissReason != "system_prompt_mutated" {
		t.Fatalf("expected system_prompt_mutated, got %s", ev2.CacheMissReason)
	}

	prom := reg.PrometheusText()
	if !strings.Contains(prom, "ctxguard_provider_cache_creation_tokens_total 2400") {
		t.Fatalf("missing cache creation prometheus metric:\n%s", prom)
	}
}

func TestVisionGuardStripsExifAndDedupesImages(t *testing.T) {
	// Synthetic JPEG: SOI (FF D8) + APP1 EXIF segment (FF E1 00 08 'E''x''i''f' 00 00) + EOI (FF D9)
	jpegWithExif := []byte{0xff, 0xd8, 0xff, 0xe1, 0x00, 0x08, 'E', 'x', 'i', 'f', 0x00, 0x00, 0xff, 0xd9}
	jpegClean := []byte{0xff, 0xd8, 0xff, 0xd9}
	b1 := base64.StdEncoding.EncodeToString(jpegWithExif)
	b2 := base64.StdEncoding.EncodeToString(jpegClean)

	raw := map[string]any{
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/jpeg", "data": b1}},
					map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/jpeg", "data": b2}},
				},
			},
		},
	}
	rawBytes, _ := json.Marshal(raw)
	outBytes, stats, err := AlignAndRedactPayload(rawBytes, true, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stats.ImagesScanned != 2 || stats.ExifBytesStripped != 10 || stats.ImagesDeduped != 1 {
		t.Fatalf("unexpected vision stats: %+v", stats)
	}
	if !strings.Contains(string(outBytes), "duplicate screenshot") {
		t.Fatalf("expected duplicate screenshot marker in %s", string(outBytes))
	}
}

func TestSlidingHistoryWindowTombstonesStaleToolResults(t *testing.T) {
	msgs := make([]any, 0, 10)
	staleBody := strings.Repeat("old database dump line 1234567890\n", 25)
	for i := 0; i < 9; i++ {
		if i == 1 {
			msgs = append(msgs, map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "tool_result", "content": staleBody},
				},
			})
		} else {
			msgs = append(msgs, map[string]any{
				"role": "user",
				"content": []any{map[string]any{"type": "text", "text": "short msg"}},
			})
		}
	}
	rawBytes, _ := json.Marshal(map[string]any{"messages": msgs})
	outBytes, stats, err := AlignAndRedactPayload(rawBytes, true, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stats.TombstonedBlocks != 1 || stats.HistoryTokensReclaimed == 0 || stats.BreakpointsInjected < 1 {
		t.Fatalf("expected tombstoning & breakpoint injection, got: %+v", stats)
	}
	if !strings.Contains(string(outBytes), "ctxguard history-window: tombstoned stale tool_result") {
		t.Fatalf("missing tombstone in output")
	}
}

func TestStickyRoutingAndBackgroundFastTiering(t *testing.T) {
	cfg := StickyRouterConfig{
		PrimaryPool:     []string{"https://node-a.internal", "https://node-b.internal", "https://node-c.internal"},
		FastUpstreamURL: "http://127.0.0.1:11434",
		FastModel:       "claude-3-5-haiku-latest",
	}

	d1 := ResolveCacheAwareRoute("session-xyz", map[string]any{"tools": []any{map[string]any{"name": "read"}}}, http.Header{}, cfg)
	d2 := ResolveCacheAwareRoute("session-xyz", map[string]any{"tools": []any{map[string]any{"name": "read"}}}, http.Header{}, cfg)
	if d1.Tier != "primary" || d1.UpstreamURL != d2.UpstreamURL {
		t.Fatalf("expected deterministic sticky primary affinity, got %+v vs %+v", d1, d2)
	}

	fastDoc := map[string]any{
		"messages": []any{map[string]any{"role": "user", "content": "Summarize these lint errors quickly"}},
	}
	df := ResolveCacheAwareRoute("session-xyz", fastDoc, http.Header{}, cfg)
	if df.Tier != "fast" || df.UpstreamURL != "http://127.0.0.1:11434" || df.TargetModel != "claude-3-5-haiku-latest" {
		t.Fatalf("expected background fast tier offload, got %+v", df)
	}
}

func TestCrossProviderTranslationAndFailover(t *testing.T) {
	if !IsRetryableFailoverStatus(http.StatusTooManyRequests) || !IsRetryableFailoverStatus(http.StatusServiceUnavailable) {
		t.Fatalf("expected 429 and 503 to trigger cross-provider failover")
	}
	doc := map[string]any{
		"system": "Be terse.",
		"messages": []any{
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_use", "name": "ctx_read_file"},
				map[string]any{"type": "text", "text": "Fix login"},
			}},
		},
	}
	state := BuildCanonicalSessionState("s-fail", doc)
	if len(state.CompletedTools) != 1 || state.CompletedTools[0] != "called ctx_read_file" {
		t.Fatalf("unexpected canonical completed tools: %+v", state.CompletedTools)
	}

	ep, payload := TranslateCanonicalToProvider(state, FallbackTarget{
		Provider: "openai", UpstreamURL: "https://api.openai.com", Model: "gpt-4o",
	})
	if ep != "/v1/chat/completions" || payload["model"] != "gpt-4o" {
		t.Fatalf("unexpected openai translation: ep=%s payload=%+v", ep, payload)
	}
}

func TestRedactSecretsCatchesEnvPrefixedJSONAndBareAssignments(t *testing.T) {
	input := strings.Join([]string{
		`MY_SERVICE_API_KEY=Xk9pL2mQ7vR4tW8zB1nC6yD3`,
		`AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`,
		`DATABASE_PASSWORD="P4ssw0rdValueWithHighEntropy99"`,
		`{"api_key":"Ab3Cd5Ef7Gh9Ij1Kl3Mn5Op7Qr","password":"Zy9Xw7Vu5Ts3Rq1Po9Nm7Lk5Ji"}`,
		`api_key: Qw8Er6Ty4Ui2Op0As9Df7Gh5Jk`,
		`GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234`,
		`tokenizer_model=claude-3-5-sonnet-20241022`,
		`public_key=Mn9Pq7Rs5Tu3Vw1Xy8Za6Bc4De`,
		`MY_API_KEY=your_lowercase_placeholder_key_value`,
	}, "\n")

	out, count, types := RedactSecrets(input)
	if count < 7 {
		t.Fatalf("expected >=7 redactions, got %d (%v)\n%s", count, types, out)
	}
	for _, leaked := range []string{
		"Xk9pL2mQ7vR4tW8zB1nC6yD3",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"P4ssw0rdValueWithHighEntropy99",
		"Ab3Cd5Ef7Gh9Ij1Kl3Mn5Op7Qr",
		"Zy9Xw7Vu5Ts3Rq1Po9Nm7Lk5Ji",
		"Qw8Er6Ty4Ui2Op0As9Df7Gh5Jk",
		"ghp_1234567890",
	} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret %q leaked in output:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, "[REDACTED:high_entropy_secret]") || !strings.Contains(out, "[REDACTED:github_token]") {
		t.Fatalf("missing expected placeholders in output:\n%s", out)
	}
	if !strings.Contains(out, "tokenizer_model=claude-3-5-sonnet-20241022") {
		t.Fatalf("benign tokenizer_model was altered:\n%s", out)
	}
	if !strings.Contains(out, "public_key=Mn9Pq7Rs5Tu3Vw1Xy8Za6Bc4De") {
		t.Fatalf("benign public_key was altered:\n%s", out)
	}
	if !strings.Contains(out, "MY_API_KEY=your_lowercase_placeholder_key_value") {
		t.Fatalf("lowercase placeholder was altered:\n%s", out)
	}

	out2, count2, _ := RedactSecrets(out)
	if count2 != 0 || out2 != out {
		t.Fatalf("expected idempotent redaction, got count=%d", count2)
	}
}
