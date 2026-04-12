package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aryakoste/depdoctor/core"
)

const osvBatchURL = "https://api.osv.dev/v1/querybatch"
const osvVulnURL = "https://api.osv.dev/v1/vulns/"

var httpClient = &http.Client{Timeout: 30 * time.Second}

// Query sends all dependencies to OSV in one batch request and returns vulns
// keyed by dependency index. OSV covers npm, Go, Maven, PyPI with one API.
func Query(deps []core.Dependency, eco core.Ecosystem) ([]core.Vuln, error) {
	if len(deps) == 0 {
		return nil, nil
	}

	type pkg struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type query struct {
		Package pkg    `json:"package"`
		Version string `json:"version"`
	}
	type batch struct {
		Queries []query `json:"queries"`
	}

	b := batch{Queries: make([]query, 0, len(deps))}
	for _, d := range deps {
		b.Queries = append(b.Queries, query{
			Package: pkg{Name: d.Name, Ecosystem: string(eco)},
			Version: d.Version,
		})
	}
	body, _ := json.Marshal(b)

	resp, err := httpClient.Post(osvBatchURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("osv batch request: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("osv batch status %d: %s", resp.StatusCode, string(raw))
	}

	type vulnRef struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
	}
	type result struct {
		Vulns []vulnRef `json:"vulns"`
	}
	var parsed struct {
		Results []result `json:"results"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse osv batch: %w", err)
	}

	// Collect unique vuln IDs and fetch full details for each.
	seen := map[string]struct {
		dep core.Dependency
	}{}
	for i, r := range parsed.Results {
		if i >= len(deps) {
			break
		}
		for _, vr := range r.Vulns {
			if _, ok := seen[vr.ID]; ok {
				continue
			}
			seen[vr.ID] = struct{ dep core.Dependency }{dep: deps[i]}
		}
	}

	var out []core.Vuln
	for id, entry := range seen {
		full, err := fetchVuln(id)
		if err != nil {
			// Best-effort: skip this one, keep going.
			continue
		}
		out = append(out, toCoreVuln(full, entry.dep, eco))
	}
	return out, nil
}

// osvVuln is the shape returned by /v1/vulns/{id}
type osvVuln struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	Details  string `json:"details"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced,omitempty"`
				Fixed      string `json:"fixed,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
}

func fetchVuln(id string) (*osvVuln, error) {
	resp, err := httpClient.Get(osvVulnURL + id)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("osv vuln status %d", resp.StatusCode)
	}
	var v osvVuln
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return nil, err
	}
	return &v, nil
}

func toCoreVuln(v *osvVuln, dep core.Dependency, eco core.Ecosystem) core.Vuln {
	// Find first "fixed" event for this package.
	fixed := ""
	for _, aff := range v.Affected {
		if !strings.EqualFold(aff.Package.Name, dep.Name) {
			continue
		}
		for _, r := range aff.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					fixed = e.Fixed
					break
				}
			}
			if fixed != "" {
				break
			}
		}
	}

	url := ""
	for _, ref := range v.References {
		if ref.Type == "ADVISORY" || ref.Type == "WEB" {
			url = ref.URL
			break
		}
	}

	sev := strings.ToLower(v.DatabaseSpecific.Severity)
	if sev == "" && len(v.Severity) > 0 {
		sev = deriveSeverityFromCVSS(v.Severity[0].Score)
	}

	title := v.Summary
	if title == "" {
		title = firstLine(v.Details)
	}

	return core.Vuln{
		ID:          v.ID,
		Ecosystem:   eco,
		Package:     dep.Name,
		Version:     dep.Version,
		FixedIn:     fixed,
		Severity:    sev,
		Title:       title,
		URL:         url,
		IsDirect:    dep.IsDirect,
		ParentChain: dep.ParentChain,
		Source:      "osv",
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// deriveSeverityFromCVSS is a rough CVSS → severity band mapping.
func deriveSeverityFromCVSS(score string) string {
	// CVSS strings look like "CVSS:3.1/AV:N/..." — we don't parse vectors,
	// just fall back to "unknown" and let native scanners fill it in.
	if score == "" {
		return "unknown"
	}
	return "unknown"
}

// Merge combines native and OSV vulns, preferring native entries when IDs collide.
func Merge(native, osv []core.Vuln) []core.Vuln {
	seen := map[string]bool{}
	out := make([]core.Vuln, 0, len(native)+len(osv))
	for _, v := range native {
		out = append(out, v)
		seen[v.ID+"|"+v.Package] = true
	}
	for _, v := range osv {
		if seen[v.ID+"|"+v.Package] {
			continue
		}
		out = append(out, v)
	}
	return out
}
