package gomod

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/aryakoste/depdoctor/core"
)

type Plugin struct{}

func New() *Plugin { return &Plugin{} }

func (p *Plugin) Name() core.Ecosystem { return core.EcoGo }

func (p *Plugin) Detect(root string) bool {
	_, err := os.Stat(filepath.Join(root, "go.mod"))
	return err == nil
}

func (p *Plugin) Scan(root string) (core.ScanResult, error) {
	var out core.ScanResult

	directs, all, err := parseGoMod(root)
	if err != nil {
		return out, err
	}

	// `go list -m -json all` gives us the full resolved module graph if available.
	if full, err := listAllModules(root, directs); err == nil && len(full) > 0 {
		out.Dependencies = full
	} else {
		out.Dependencies = all
	}

	// govulncheck as native source (best-effort).
	if vulns, err := runGovulncheck(root); err == nil {
		out.NativeVulns = vulns
	}
	return out, nil
}

func (p *Plugin) Plan(root string, v core.Vuln) core.FixPlan {
	plan := core.FixPlan{
		VulnID:      v.ID,
		Ecosystem:   core.EcoGo,
		Package:     v.Package,
		FromVersion: v.Version,
		ToVersion:   v.FixedIn,
		Risk:        core.RiskFromSeverity(v.Severity),
	}

	switch {
	case v.FixedIn == "":
		plan.Strategy = core.StrategyManual
		plan.BreakingNote = "No fixed version published yet."

	case v.IsDirect && !core.IsMajorBump(v.Version, v.FixedIn):
		plan.Strategy = core.StrategyDirectBump
		plan.Commands = []string{fmt.Sprintf("go get %s@v%s", v.Package, strings.TrimPrefix(v.FixedIn, "v")), "go mod tidy"}
		plan.FileChanges = []core.FileChange{{
			File:        "go.mod",
			Description: fmt.Sprintf("bump %s to v%s", v.Package, v.FixedIn),
		}}

	case v.IsDirect && core.IsMajorBump(v.Version, v.FixedIn):
		plan.Strategy = core.StrategyMajorUpgrade
		plan.BreakingNote = fmt.Sprintf("Major bump: in Go, a new major version means a new import path (/v2, /v3). Manual migration required.")

	default:
		// Transitive: use `go mod edit -replace` to pin the vulnerable module.
		plan.Strategy = core.StrategyOverride
		plan.Commands = []string{
			fmt.Sprintf("go mod edit -require=%s@v%s", v.Package, strings.TrimPrefix(v.FixedIn, "v")),
			"go mod tidy",
		}
		plan.FileChanges = []core.FileChange{{
			File:        "go.mod",
			Description: fmt.Sprintf("add require %s v%s (transitive pin)", v.Package, v.FixedIn),
		}}
		if len(v.ParentChain) > 0 {
			plan.BreakingNote = "Via: " + strings.Join(v.ParentChain, " → ")
		}
	}

	plan.CanAutoApply = core.AutoApplyable(plan.Risk, plan.Strategy)
	return plan
}

func (p *Plugin) Apply(root string, plan core.FixPlan, dryRun bool) core.ApplyResult {
	res := core.ApplyResult{VulnID: plan.VulnID, Package: plan.Package, Ecosystem: core.EcoGo}
	if !plan.CanAutoApply {
		res.Error = "plan requires manual review"
		return res
	}
	for _, cmdStr := range plan.Commands {
		if dryRun {
			res.Applied = append(res.Applied, "[dry-run] "+cmdStr)
			continue
		}
		if err := runCmd(root, cmdStr); err != nil {
			res.Error = err.Error()
			return res
		}
		res.Applied = append(res.Applied, "ran: "+cmdStr)
	}
	res.Success = true
	res.RollbackCmd = "git checkout -- go.mod go.sum"
	return res
}

// -- helpers --

// parseGoMod does a tolerant line-based parse of go.mod. Avoids a golang.org/x/mod
// dependency so the project stays stdlib-only.
func parseGoMod(root string) (directs map[string]string, all []core.Dependency, err error) {
	f, err := os.Open(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	directs = map[string]string{}
	inRequireBlock := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequireBlock = true
			continue
		}
		if inRequireBlock && line == ")" {
			inRequireBlock = false
			continue
		}
		if inRequireBlock || strings.HasPrefix(line, "require ") {
			spec := strings.TrimPrefix(line, "require ")
			spec = strings.TrimSpace(spec)
			// Split "modname v1.2.3 // indirect"
			isIndirect := strings.Contains(spec, "// indirect")
			if i := strings.Index(spec, "//"); i >= 0 {
				spec = strings.TrimSpace(spec[:i])
			}
			parts := strings.Fields(spec)
			if len(parts) >= 2 {
				name, ver := parts[0], strings.TrimPrefix(parts[1], "v")
				if !isIndirect {
					directs[name] = ver
				}
				all = append(all, core.Dependency{
					Name: name, Version: ver, IsDirect: !isIndirect,
				})
			}
		}
	}
	return directs, all, sc.Err()
}

func listAllModules(root string, directs map[string]string) ([]core.Dependency, error) {
	cmd := exec.Command("go", "list", "-m", "-json", "all")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	// `go list -m -json all` emits a stream of JSON objects.
	dec := json.NewDecoder(strings.NewReader(string(out)))
	var deps []core.Dependency
	for dec.More() {
		var m struct {
			Path    string
			Version string
			Main    bool
		}
		if err := dec.Decode(&m); err != nil {
			return nil, err
		}
		if m.Main || m.Version == "" {
			continue
		}
		_, isDirect := directs[m.Path]
		deps = append(deps, core.Dependency{
			Name: m.Path, Version: strings.TrimPrefix(m.Version, "v"), IsDirect: isDirect,
		})
	}
	return deps, nil
}

func runGovulncheck(root string) ([]core.Vuln, error) {
	cmd := exec.Command("govulncheck", "-json", "./...")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no govulncheck output")
	}
	// govulncheck streams newline-delimited JSON messages.
	var vulns []core.Vuln
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for dec.More() {
		var msg struct {
			OSV *struct {
				ID       string `json:"id"`
				Summary  string `json:"summary"`
				Affected []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Ranges []struct {
						Events []struct {
							Introduced string `json:"introduced,omitempty"`
							Fixed      string `json:"fixed,omitempty"`
						} `json:"events"`
					} `json:"ranges"`
				} `json:"affected"`
			} `json:"osv"`
		}
		if err := dec.Decode(&msg); err != nil {
			break
		}
		if msg.OSV == nil || len(msg.OSV.Affected) == 0 {
			continue
		}
		aff := msg.OSV.Affected[0]
		fixed := ""
		for _, r := range aff.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					fixed = e.Fixed
					break
				}
			}
		}
		vulns = append(vulns, core.Vuln{
			ID:        msg.OSV.ID,
			Ecosystem: core.EcoGo,
			Package:   aff.Package.Name,
			FixedIn:   strings.TrimPrefix(fixed, "v"),
			Severity:  "unknown",
			Title:     msg.OSV.Summary,
			Source:    "govulncheck",
		})
	}
	return vulns, nil
}

func runCmd(dir, cmdStr string) error {
	parts := strings.Fields(cmdStr)
	if len(parts) == 0 {
		return nil
	}
	c := exec.Command(parts[0], parts[1:]...)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v\n%s", cmdStr, err, string(out))
	}
	return nil
}
