package core

import "strings"

// MajorOf extracts the major version from a version or range string.
// Handles "^1.2.3", "~1.2.3", "1.2.3", ">=1.2.0 <2.0.0", "v1.2.3", "1.2".
func MajorOf(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimLeft(v, "^~=v ")
	if idx := strings.IndexAny(v, " <>=,"); idx > 0 {
		v = v[:idx]
	}
	parts := strings.SplitN(v, ".", 2)
	if len(parts) == 0 || parts[0] == "" {
		return ""
	}
	return parts[0]
}

// IsMajorBump reports whether `to` is a different major version than `from`.
// Returns false when either side is unparseable.
func IsMajorBump(from, to string) bool {
	f, t := MajorOf(from), MajorOf(to)
	return f != "" && t != "" && f != t
}

// RiskFromSeverity maps an OSV/advisory severity to a risk level.
func RiskFromSeverity(sev string) RiskLevel {
	switch strings.ToLower(sev) {
	case "low":
		return RiskLow
	case "moderate", "medium":
		return RiskModerate
	case "high", "critical":
		return RiskHigh
	default:
		return RiskUnknown
	}
}

// AutoApplyable returns true if a plan's risk is low enough to auto-apply
// without human review. High/critical and unknown require manual confirmation.
func AutoApplyable(risk RiskLevel, strategy Strategy) bool {
	if strategy == StrategyManual || strategy == StrategyMajorUpgrade {
		return false
	}
	return risk == RiskLow || risk == RiskModerate
}
