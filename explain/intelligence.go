package explain

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DependencyIntel holds AI-generated intelligence about a single package.
type DependencyIntel struct {
	Summary           string        `json:"summary"`
	Category          string        `json:"category"`
	Maturity          string        `json:"maturity"`           // mature | stable | emerging | deprecated
	UseCases          []string      `json:"use_cases"`
	Alternatives      []Alternative `json:"alternatives"`
	PerformanceImpact string        `json:"performance_impact"` // low | medium | high
	BundleSizeKB      int           `json:"bundle_size_kb"`     // estimated minified size; 0 = server-only
	License           string        `json:"license"`            // e.g. "MIT", "Apache-2.0"
	MaintenanceStatus string        `json:"maintenance_status"` // active | slow | abandoned | unknown
	SecurityScore     int           `json:"security_score"`     // 1-10 (10 = excellent track record)
	PopularitySignal  string        `json:"popularity_signal"`  // e.g. "100M+ weekly downloads"
}

// Alternative describes a comparable package a developer might consider instead.
type Alternative struct {
	Name     string `json:"name"`
	Reason   string `json:"reason"`
	TradeOff string `json:"trade_off"`
}

const analyzeSystemPrompt = `You are a software dependency expert with deep knowledge of npm, Go, PyPI, and Maven ecosystems. Analyze packages and return structured JSON intelligence. Respond ONLY with a valid JSON object — no prose, no markdown fences, nothing outside the JSON.`

// AnalyzeDependency calls Claude to produce structured intelligence about a package.
// Returns a zero-value DependencyIntel (not an error) when the explainer is disabled.
func (e *Explainer) AnalyzeDependency(pkg, version, ecosystem string) (DependencyIntel, error) {
	if !e.Enabled() {
		return DependencyIntel{}, nil
	}

	prompt := fmt.Sprintf(`Package: %s
Version: %s
Ecosystem: %s

Return exactly this JSON shape:
{
  "summary": "<2-3 sentence technical description of what this package does and why developers use it>",
  "category": "<short phrase like 'HTTP Router', 'Database Driver', 'Testing Framework', 'Logging'>",
  "maturity": "<one of exactly: mature | stable | emerging | deprecated>",
  "use_cases": ["<concrete use case 1>", "<concrete use case 2>", "<concrete use case 3>"],
  "alternatives": [
    {"name": "<alt package name>", "reason": "<why a developer might prefer it>", "trade_off": "<what you lose by switching>"}
  ],
  "performance_impact": "<one of exactly: low | medium | high>",
  "bundle_size_kb": <estimated minified+gzipped size as integer KB; use 0 for pure server-side packages>,
  "license": "<SPDX identifier or common name, e.g. MIT, Apache-2.0, GPL-3.0>",
  "maintenance_status": "<one of exactly: active | slow | abandoned | unknown>",
  "security_score": <integer 1-10; 10 = excellent security track record, 1 = known issues or poor practices>,
  "popularity_signal": "<brief note like '100M+ weekly downloads', 'top 50 npm package', or 'niche library'>"
}

Rules:
- summary: concrete technical problem it solves (2-3 sentences)
- category: single short phrase, title-cased
- maturity: exactly one word from the allowed set
- use_cases: 3 concrete developer scenarios, each at most 12 words
- alternatives: 2-3 packages in the same ecosystem with honest trade-offs
- performance_impact: runtime overhead introduced when using this package (low = negligible, high = significant)
- bundle_size_kb: 0 for packages that never run in the browser
- security_score: based on CVE history, security audit practices, and maintainer responsiveness
- Respond with ONLY the JSON object, nothing else`, pkg, version, ecosystem)

	text, err := e.doRequest(msgReq{
		Model:     model,
		MaxTokens: 800,
		System: []systemBlock{{
			Type:         "text",
			Text:         analyzeSystemPrompt,
			CacheControl: &cacheControl{Type: "ephemeral"},
		}},
		Messages: []message{{Role: "user", Content: prompt}},
	})
	if err != nil {
		return DependencyIntel{}, err
	}

	jsonStr := extractJSON(text)
	var intel DependencyIntel
	if err := json.Unmarshal([]byte(jsonStr), &intel); err != nil {
		return DependencyIntel{}, fmt.Errorf("parse intelligence json: %w", err)
	}
	return intel, nil
}

// extractJSON finds and returns the outermost JSON object in s.
// Claude sometimes wraps JSON in markdown fences despite instructions.
func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	start := strings.Index(s, "{")
	if start < 0 {
		return s
	}
	end := strings.LastIndex(s, "}")
	if end < start {
		return s[start:]
	}
	return s[start : end+1]
}
