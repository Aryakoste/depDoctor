package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/aryakoste/depdoctor/core"
)

type Bundle struct {
	Ecosystems   []core.Ecosystem   `json:"ecosystems"`
	Vulns        []core.Vuln        `json:"vulns"`
	Explanations map[string]string  `json:"explanations,omitempty"`
	Plans        []core.FixPlan     `json:"plans,omitempty"`
	ApplyResults []core.ApplyResult `json:"apply_results,omitempty"`
}

func WriteJSON(w io.Writer, b Bundle) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

func WriteText(w io.Writer, b Bundle) {
	fmt.Fprintf(w, "depdoctor — detected ecosystems: %s\n\n", ecosystemList(b.Ecosystems))

	if len(b.Vulns) == 0 {
		fmt.Fprintln(w, "✓ No vulnerabilities found.")
		return
	}

	order := map[string]int{"critical": 0, "high": 1, "moderate": 2, "low": 3, "unknown": 4, "": 5}
	sort.Slice(b.Vulns, func(i, j int) bool {
		oi, oj := order[b.Vulns[i].Severity], order[b.Vulns[j].Severity]
		if oi != oj {
			return oi < oj
		}
		if b.Vulns[i].Ecosystem != b.Vulns[j].Ecosystem {
			return b.Vulns[i].Ecosystem < b.Vulns[j].Ecosystem
		}
		return b.Vulns[i].Package < b.Vulns[j].Package
	})

	fmt.Fprintf(w, "Found %d vulnerabilities across %d ecosystem(s)\n\n", len(b.Vulns), len(b.Ecosystems))

	plansByKey := map[string]core.FixPlan{}
	for _, p := range b.Plans {
		plansByKey[string(p.Ecosystem)+"|"+p.VulnID] = p
	}

	for _, v := range b.Vulns {
		sev := v.Severity
		if sev == "" {
			sev = "unknown"
		}
		fmt.Fprintf(w, "── [%s] %s/%s @ %s  (%s)\n",
			strings.ToUpper(sev), v.Ecosystem, v.Package, v.Version, v.Source)
		if v.Title != "" {
			fmt.Fprintf(w, "   %s\n", v.Title)
		}
		if v.URL != "" {
			fmt.Fprintf(w, "   %s\n", v.URL)
		}
		if !v.IsDirect && len(v.ParentChain) > 0 {
			fmt.Fprintf(w, "   via: %s\n", strings.Join(v.ParentChain, " → "))
		}
		if exp := b.Explanations[v.ID]; exp != "" {
			fmt.Fprintf(w, "   ai: %s\n", strings.ReplaceAll(exp, "\n", "\n       "))
		}
		if p, ok := plansByKey[string(v.Ecosystem)+"|"+v.ID]; ok {
			fmt.Fprintf(w, "   fix: %s → %s (%s, risk=%s, auto=%v)\n",
				p.FromVersion, p.ToVersion, p.Strategy, p.Risk, p.CanAutoApply)
			if p.BreakingNote != "" {
				fmt.Fprintf(w, "        note: %s\n", p.BreakingNote)
			}
		}
		fmt.Fprintln(w)
	}

	if len(b.ApplyResults) > 0 {
		fmt.Fprintln(w, "── Apply results ──")
		for _, r := range b.ApplyResults {
			status := "✓"
			if !r.Success {
				status = "✗"
			}
			fmt.Fprintf(w, "%s [%s] %s (%s)\n", status, r.Ecosystem, r.Package, r.VulnID)
			for _, a := range r.Applied {
				fmt.Fprintf(w, "    %s\n", a)
			}
			if r.Error != "" {
				fmt.Fprintf(w, "    error: %s\n", r.Error)
			}
		}
	}
}

func ecosystemList(ecos []core.Ecosystem) string {
	if len(ecos) == 0 {
		return "none"
	}
	strs := make([]string, len(ecos))
	for i, e := range ecos {
		strs[i] = string(e)
	}
	return strings.Join(strs, ", ")
}
