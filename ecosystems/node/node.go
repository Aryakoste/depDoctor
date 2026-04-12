package node

import (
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

func (p *Plugin) Name() core.Ecosystem { return core.EcoNpm }

func (p *Plugin) Detect(root string) bool {
	_, err := os.Stat(filepath.Join(root, "package.json"))
	return err == nil
}

func (p *Plugin) Scan(root string) (core.ScanResult, error) {
	var out core.ScanResult

	directs, err := readDirectDeps(root)
	if err != nil {
		return out, fmt.Errorf("read package.json: %w", err)
	}

	// Walk package-lock.json for the full installed set.
	deps, err := walkLockfile(root, directs)
	if err == nil {
		out.Dependencies = deps
	}

	// Try npm audit as the native source. Best-effort — ignore errors,
	// OSV fallback will handle it if audit is unavailable.
	if vulns, err := runNpmAudit(root, directs); err == nil {
		out.NativeVulns = vulns
	}
	return out, nil
}

func (p *Plugin) Plan(root string, v core.Vuln) core.FixPlan {
	plan := core.FixPlan{
		VulnID:      v.ID,
		Ecosystem:   core.EcoNpm,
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
		plan.Commands = []string{fmt.Sprintf("npm install %s@%s", v.Package, v.FixedIn)}
		plan.FileChanges = []core.FileChange{{
			File:        "package.json",
			Description: fmt.Sprintf("set dependencies.%s = ^%s", v.Package, v.FixedIn),
		}}

	case v.IsDirect && core.IsMajorBump(v.Version, v.FixedIn):
		plan.Strategy = core.StrategyMajorUpgrade
		plan.BreakingNote = fmt.Sprintf("Major bump %s → %s. Review changelog.", v.Version, v.FixedIn)
		plan.Commands = []string{fmt.Sprintf("npm install %s@%s", v.Package, v.FixedIn)}

	default:
		plan.Strategy = core.StrategyOverride
		plan.FileChanges = []core.FileChange{{
			File:        "package.json",
			Description: fmt.Sprintf("add overrides.%s = %s", v.Package, v.FixedIn),
		}}
		plan.Commands = []string{"npm install", "npm dedupe"}
		if len(v.ParentChain) > 0 {
			plan.BreakingNote = "Via: " + strings.Join(v.ParentChain, " → ")
		}
	}

	plan.CanAutoApply = core.AutoApplyable(plan.Risk, plan.Strategy)
	return plan
}

func (p *Plugin) Apply(root string, plan core.FixPlan, dryRun bool) core.ApplyResult {
	res := core.ApplyResult{VulnID: plan.VulnID, Package: plan.Package, Ecosystem: core.EcoNpm}
	if !plan.CanAutoApply {
		res.Error = "plan requires manual review"
		return res
	}

	pkgPath := filepath.Join(root, "package.json")
	switch plan.Strategy {
	case core.StrategyDirectBump:
		if dryRun {
			res.Applied = append(res.Applied, fmt.Sprintf("[dry-run] set dependencies.%s = ^%s", plan.Package, plan.ToVersion))
		} else {
			if err := patchJSON(pkgPath, []string{"dependencies", plan.Package}, "^"+plan.ToVersion); err != nil {
				res.Error = err.Error()
				return res
			}
			res.Applied = append(res.Applied, "updated package.json")
		}
	case core.StrategyOverride:
		if dryRun {
			res.Applied = append(res.Applied, fmt.Sprintf("[dry-run] add overrides.%s = %s", plan.Package, plan.ToVersion))
		} else {
			if err := patchJSON(pkgPath, []string{"overrides", plan.Package}, plan.ToVersion); err != nil {
				res.Error = err.Error()
				return res
			}
			res.Applied = append(res.Applied, "added override in package.json")
		}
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
	res.RollbackCmd = "git checkout -- package.json package-lock.json"
	return res
}

// -- helpers --

func readDirectDeps(root string) (map[string]string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "package.json"))
	if err != nil {
		return nil, err
	}
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range pkg.Dependencies {
		out[k] = v
	}
	for k, v := range pkg.DevDependencies {
		out[k] = v
	}
	return out, nil
}

func walkLockfile(root string, directs map[string]string) ([]core.Dependency, error) {
	raw, err := os.ReadFile(filepath.Join(root, "package-lock.json"))
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil, err
	}
	var out []core.Dependency
	for path, info := range lock.Packages {
		if path == "" || info.Version == "" {
			continue
		}
		// "node_modules/foo" or "node_modules/@scope/foo"
		name := path
		if i := strings.LastIndex(path, "node_modules/"); i >= 0 {
			name = path[i+len("node_modules/"):]
		}
		_, isDirect := directs[name]
		out = append(out, core.Dependency{
			Name: name, Version: info.Version, IsDirect: isDirect,
		})
	}
	return out, nil
}

func runNpmAudit(root string, directs map[string]string) ([]core.Vuln, error) {
	cmd := exec.Command("npm", "audit", "--json")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty audit output")
	}
	var rep struct {
		Vulnerabilities map[string]struct {
			Name     string          `json:"name"`
			Severity string          `json:"severity"`
			Via      json.RawMessage `json:"via"`
			Range    string          `json:"range"`
			FixAvail json.RawMessage `json:"fixAvailable"`
			Effects  []string        `json:"effects"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		return nil, err
	}
	type viaDetail struct {
		Source int    `json:"source"`
		Name   string `json:"name"`
		Title  string `json:"title"`
		URL    string `json:"url"`
	}
	type fixDetail struct {
		Version string `json:"version"`
	}

	var vulns []core.Vuln
	for name, v := range rep.Vulnerabilities {
		fixed := ""
		var fd fixDetail
		_ = json.Unmarshal(v.FixAvail, &fd)
		fixed = fd.Version

		var details []viaDetail
		_ = json.Unmarshal(v.Via, &details)

		_, isDirect := directs[name]
		if len(details) == 0 || details[0].Title == "" {
			vulns = append(vulns, core.Vuln{
				ID: "npm-" + name, Ecosystem: core.EcoNpm, Package: name,
				Version: v.Range, FixedIn: fixed, Severity: v.Severity,
				Title: "Vulnerable " + name, IsDirect: isDirect,
				ParentChain: v.Effects, Source: "npm-audit",
			})
			continue
		}
		for _, d := range details {
			id := d.URL
			if id == "" {
				id = fmt.Sprintf("npm-%d", d.Source)
			}
			vulns = append(vulns, core.Vuln{
				ID: id, Ecosystem: core.EcoNpm, Package: name,
				Version: v.Range, FixedIn: fixed, Severity: v.Severity,
				Title: d.Title, URL: d.URL, IsDirect: isDirect,
				ParentChain: v.Effects, Source: "npm-audit",
			})
		}
	}
	return vulns, nil
}

func patchJSON(path string, keyPath []string, newVal string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	cur := doc
	for i, k := range keyPath {
		if i == len(keyPath)-1 {
			cur[k] = newVal
			break
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[k] = next
		}
		cur = next
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0644)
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
