package align

import (
	"encoding/json"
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

func TestMetricsRegistryRecordsPerUserAndPrometheus(t *testing.T) {
	reg := NewMetricsRegistry(3.0)
	sig := reg.Record("alice", PayloadStats{RawTokens: 10000, KeptTokens: 2000, SavedTokens: 8000, RedactionsCount: 2}, "test-secret")
	if len(sig) != 64 {
		t.Fatalf("expected 64-char sha256 hmac, got %d", len(sig))
	}
	prom := reg.PrometheusText()
	if !strings.Contains(prom, `ctxguard_user_saved_tokens_total{user="alice"} 8000`) {
		t.Fatalf("missing per-user prometheus metric:\n%s", prom)
	}
}
