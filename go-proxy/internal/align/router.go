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
