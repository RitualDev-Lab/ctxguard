package align

import (
	"hash/fnv"
	"net/http"
	"regexp"
	"strings"
)

// StickyRouterConfig holds primary KV-cache node pool and optional fast-tier settings.
type StickyRouterConfig struct {
	PrimaryPool     []string
	FastUpstreamURL string
	FastModel       string
}

// RouteDecision describes where an incoming LLM call should be forwarded.
type RouteDecision struct {
	Tier        string `json:"tier"`
	UpstreamURL string `json:"upstream_url"`
	TargetModel string `json:"target_model,omitempty"`
	Reason      string `json:"reason"`
}

var fastTaskRe = regexp.MustCompile(`(?i)\b(summarize|summary|triage|classify|classification|index|commit message|lint check|changelog)\b`)

// PickStickyUpstream deterministically hashes sessionID (FNV-1a 32-bit) to a single warm cache node.
func PickStickyUpstream(sessionID string, pool []string) string {
	clean := make([]string, 0, len(pool))
	for _, u := range pool {
		trimmed := strings.TrimRight(strings.TrimSpace(u), "/")
		if trimmed != "" {
			clean = append(clean, trimmed)
		}
	}
	if len(clean) == 0 {
		return "https://api.anthropic.com"
	}
	if len(clean) == 1 {
		return clean[0]
	}
	h := fnv.New32a()
	if sessionID == "" {
		sessionID = "default"
	}
	_, _ = h.Write([]byte(sessionID))
	idx := int(h.Sum32()) % len(clean)
	return clean[idx]
}

// ResolveCacheAwareRoute keeps active coding threads cache-pinned while offloading lightweight background tasks.
func ResolveCacheAwareRoute(sessionID string, doc map[string]any, headers http.Header, cfg StickyRouterConfig) RouteDecision {
	primaryURL := PickStickyUpstream(sessionID, cfg.PrimaryPool)
	tierHeader := strings.ToLower(strings.TrimSpace(headers.Get("X-CtxGuard-Tier")))
	fastBase := strings.TrimRight(strings.TrimSpace(cfg.FastUpstreamURL), "/")

	metaTier := ""
	if doc != nil {
		if meta, ok := doc["metadata"].(map[string]any); ok {
			if mt, ok := meta["ctxguard_tier"].(string); ok {
				metaTier = strings.ToLower(strings.TrimSpace(mt))
			}
		}
	}

	explicitFast := tierHeader == "fast" || metaTier == "fast"
	explicitPrimary := tierHeader == "primary" || metaTier == "primary"

	if !explicitPrimary && fastBase != "" {
		if explicitFast {
			return RouteDecision{Tier: "fast", UpstreamURL: fastBase, TargetModel: cfg.FastModel, Reason: "explicit_fast_tier"}
		}
		if doc != nil {
			msgs, _ := doc["messages"].([]any)
			tools, _ := doc["tools"].([]any)
			if len(msgs) <= 2 && len(tools) == 0 {
				sample := ""
				if len(msgs) > 0 {
					if last, ok := msgs[len(msgs)-1].(map[string]any); ok {
						if txt, ok := last["content"].(string); ok {
							sample = txt
						}
					}
				}
				if fastTaskRe.MatchString(sample) {
					return RouteDecision{Tier: "fast", UpstreamURL: fastBase, TargetModel: cfg.FastModel, Reason: "background_lightweight_task"}
				}
			}
		}
	}

	reason := "sticky_primary"
	if len(cfg.PrimaryPool) > 1 {
		reason = "sticky_session_pool_affinity"
	}
	return RouteDecision{Tier: "primary", UpstreamURL: primaryURL, Reason: reason}
}

// FallbackTarget configures a cross-provider failover endpoint (openai, gemini, ollama, anthropic).
type FallbackTarget struct {
	Provider    string `json:"provider"`
	UpstreamURL string `json:"upstream_url"`
	Model       string `json:"model"`
	APIKey      string `json:"api_key,omitempty"`
}

// CanonicalSessionState holds provider-neutral compressed session turns for 429/5xx continuity.
type CanonicalSessionState struct {
	SessionID      string            `json:"session_id"`
	SystemPrompt   string            `json:"system_prompt"`
	CompletedTools []string          `json:"completed_tools"`
	Turns          []map[string]string `json:"turns"`
}

// IsRetryableFailoverStatus reports whether status warrants cross-provider failover replay.
func IsRetryableFailoverStatus(status int) bool {
	return status == http.StatusTooManyRequests || (status >= 500 && status <= 599)
}

// BuildCanonicalSessionState distills an Anthropic/OpenAI request document into provider-neutral state.
func BuildCanonicalSessionState(sessionID string, doc map[string]any) CanonicalSessionState {
	state := CanonicalSessionState{SessionID: sessionID}
	if doc == nil {
		return state
	}
	if s, ok := doc["system"].(string); ok {
		state.SystemPrompt = s
	} else if blocks, ok := doc["system"].([]any); ok {
		var parts []string
		for _, b := range blocks {
			if m, ok := b.(map[string]any); ok {
				if txt, ok := m["text"].(string); ok && txt != "" {
					parts = append(parts, txt)
				}
			}
		}
		state.SystemPrompt = strings.Join(parts, "\n")
	}

	if msgs, ok := doc["messages"].([]any); ok {
		for _, raw := range msgs {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			role, _ := m["role"].(string)
			if role == "" {
				role = "user"
			}
			if contentStr, ok := m["content"].(string); ok && contentStr != "" {
				state.Turns = append(state.Turns, map[string]string{"role": role, "text": contentStr})
			} else if arr, ok := m["content"].([]any); ok {
				var texts []string
				for _, p := range arr {
					pm, ok := p.(map[string]any)
					if !ok {
						continue
					}
					ptype, _ := pm["type"].(string)
					switch ptype {
					case "text":
						if txt, ok := pm["text"].(string); ok && txt != "" {
							texts = append(texts, txt)
						}
					case "tool_use":
						if name, ok := pm["name"].(string); ok {
							state.CompletedTools = append(state.CompletedTools, "called "+name)
						}
					}
				}
				if len(texts) > 0 {
					state.Turns = append(state.Turns, map[string]string{"role": role, "text": strings.Join(texts, "\n")})
				}
			}
		}
	}
	return state
}

// TranslateCanonicalToProvider renders path + JSON body for openai, ollama, gemini, or anthropic targets.
func TranslateCanonicalToProvider(state CanonicalSessionState, target FallbackTarget) (string, map[string]any) {
	sysText := state.SystemPrompt
	if len(state.CompletedTools) > 0 {
		sysText = strings.TrimSpace(sysText + "\n\n[ctxguard failover continuity: " + strings.Join(state.CompletedTools, "; ") + "]")
	}
	prov := strings.ToLower(strings.TrimSpace(target.Provider))
	if prov == "openai" || prov == "ollama" {
		msgs := make([]map[string]string, 0, len(state.Turns)+1)
		if sysText != "" {
			msgs = append(msgs, map[string]string{"role": "system", "content": sysText})
		}
		for _, t := range state.Turns {
			msgs = append(msgs, map[string]string{"role": t["role"], "content": t["text"]})
		}
		endpoint := "/v1/chat/completions"
		if prov == "ollama" {
			endpoint = "/api/chat"
		}
		return endpoint, map[string]any{"model": target.Model, "messages": msgs}
	}
	if prov == "gemini" {
		contents := make([]map[string]any, 0, len(state.Turns))
		for _, t := range state.Turns {
			role := "user"
			if t["role"] == "assistant" {
				role = "model"
			}
			contents = append(contents, map[string]any{"role": role, "parts": []map[string]string{{"text": t["text"]}}})
		}
		payload := map[string]any{"contents": contents}
		if sysText != "" {
			payload["system_instruction"] = map[string]any{"parts": []map[string]string{{"text": sysText}}}
		}
		return "/v1beta/models/" + target.Model + ":generateContent", payload
	}
	msgs := make([]map[string]string, 0, len(state.Turns))
	for _, t := range state.Turns {
		msgs = append(msgs, map[string]string{"role": t["role"], "content": t["text"]})
	}
	out := map[string]any{"model": target.Model, "max_tokens": 4096, "messages": msgs}
	if sysText != "" {
		out["system"] = sysText
	}
	return "/v1/messages", out
}
