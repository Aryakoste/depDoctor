package python

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aryakoste/depdoctor/core"
)

type Plugin struct{}

func New() *Plugin { return &Plugin{} }

func (p *Plugin) Name() core.Ecosystem { return core.EcoPyPI }

func (p *Plugin) Detect(root string) bool {
	for _, f := range []string{"requirements.txt", "pyproject.toml", "Pipfile"} {
		if _, err := os.Stat(filepath.Join(root, f)); err == nil {
			return true
		}
	}
	return false
}

func (p *Plugin) Scan(root string) (core.ScanResult, error) {
	var out core.ScanResult

	// Collect direct deps from whatever manifest is present.
	directs := map[string]string{}
	if reqs, err := parseRequirements(filepath.Join(root, "requirements.txt")); err == nil {
		for k, v := range reqs {
			directs[k] = v
		}
	}
	if py, err := parsePyproject(filepath.Join(root, "pyproject.toml")); err == nil {
		for k, v := range py {
			directs[k] = v
		}
	}

	for name, ver := range directs {
		out.Dependencies = append(out.Dependencies, core.Dependency{
			Name: name, Version: ver, IsDirect: true,
		})
	}

	// pip-audit as native source (best-effort).
	if vulns, err := runPipAudit(root); err == nil {
		out.NativeVulns = vulns
	}
	return out, nil
}

func (p *Plugin) Plan(root string, v core.Vuln) core.FixPlan {
	plan := core.FixPlan{
		VulnID:      v.ID,
		Ecosystem:   core.EcoPyPI,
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
		plan.Commands = []string{fmt.Sprintf("pip install --upgrade %s==%s", v.Package, v.FixedIn)}
		plan.FileChanges = []core.FileChange{{
			File:        "requirements.txt",
			Description: fmt.Sprintf("pin %s==%s", v.Package, v.FixedIn),
		}}

	case v.IsDirect && core.IsMajorBump(v.Version, v.FixedIn):
		plan.Strategy = core.StrategyMajorUpgrade
		plan.BreakingNote = fmt.Sprintf("Major bump %s → %s. Review changelog.", v.Version, v.FixedIn)

	default:
		// Python has no clean override mechanism — we pin the transitive
		// dep directly in requirements.txt (or a new constraints.txt).
		plan.Strategy = core.StrategyOverride
		plan.Commands = []string{fmt.Sprintf("pip install %s==%s", v.Package, v.FixedIn)}
		plan.FileChanges = []core.FileChange{{
			File:        "requirements.txt",
			Description: fmt.Sprintf("pin transitive %s==%s", v.Package, v.FixedIn),
		}}
		if len(v.ParentChain) > 0 {
			plan.BreakingNote = "Via: " + strings.Join(v.ParentChain, " → ")
		}
	}

	plan.CanAutoApply = core.AutoApplyable(plan.Risk, plan.Strategy)
	return plan
}

func (p *Plugin) Apply(root string, plan core.FixPlan, dryRun bool) core.ApplyResult {
	res := core.ApplyResult{VulnID: plan.VulnID, Package: plan.Package, Ecosystem: core.EcoPyPI}
	if !plan.CanAutoApply {
		res.Error = "plan requires manual review"
		return res
	}

	reqPath := filepath.Join(root, "requirements.txt")
	if dryRun {
		res.Applied = append(res.Applied, fmt.Sprintf("[dry-run] pin %s==%s in requirements.txt", plan.Package, plan.ToVersion))
	} else {
		if err := pinInRequirements(reqPath, plan.Package, plan.ToVersion); err != nil {
			res.Error = err.Error()
			return res
		}
		res.Applied = append(res.Applied, "updated requirements.txt")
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
	res.RollbackCmd = "git checkout -- requirements.txt"
	return res
}

// -- helpers --

var reqLineRE = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=|>|<)?\s*([0-9][^\s;]*)?`)

func parseRequirements(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		m := reqLineRE.FindStringSubmatch(line)
		if len(m) >= 2 {
			name := strings.ToLower(m[1])
			ver := ""
			if len(m) >= 3 {
				ver = m[2]
			}
			out[name] = ver
		}
	}
	return out, sc.Err()
}

// parsePyproject does a targeted scan for [project] dependencies or
// [tool.poetry.dependencies] — no full TOML parser to stay stdlib-only.
func parsePyproject(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	content := string(raw)
	// Very tolerant: grab lines that look like `name = "1.2.3"` within dep sections.
	sections := []string{"[project]", "[tool.poetry.dependencies]"}
	for _, section := range sections {
		idx := strings.Index(content, section)
		if idx < 0 {
			continue
		}
		rest := content[idx+len(section):]
		end := strings.Index(rest, "\n[")
		if end > 0 {
			rest = rest[:end]
		}
		for _, line := range strings.Split(rest, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// forms: `requests = "2.31.0"` or `requests = "^2.31"`
			if eq := strings.Index(line, "="); eq > 0 {
				name := strings.TrimSpace(line[:eq])
				val := strings.Trim(strings.TrimSpace(line[eq+1:]), `"'`)
				if name != "" && val != "" && !strings.ContainsAny(name, "[]{}") {
					out[strings.ToLower(name)] = strings.TrimLeft(val, "^~>=< ")
				}
			}
		}
	}
	return out, nil
}

func runPipAudit(root string) ([]core.Vuln, error) {
	cmd := exec.Command("pip-audit", "--format", "json")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no pip-audit output")
	}
	var rep struct {
		Dependencies []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Vulns   []struct {
				ID          string   `json:"id"`
				FixVersions []string `json:"fix_versions"`
				Description string   `json:"description"`
			} `json:"vulns"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		return nil, err
	}
	var vulns []core.Vuln
	for _, d := range rep.Dependencies {
		for _, v := range d.Vulns {
			fixed := ""
			if len(v.FixVersions) > 0 {
				fixed = v.FixVersions[0]
			}
			vulns = append(vulns, core.Vuln{
				ID:        v.ID,
				Ecosystem: core.EcoPyPI,
				Package:   d.Name,
				Version:   d.Version,
				FixedIn:   fixed,
				Severity:  "unknown",
				Title:     v.Description,
				IsDirect:  true,
				Source:    "pip-audit",
			})
		}
	}
	return vulns, nil
}

func pinInRequirements(path, pkg, ver string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		// Create it if missing.
		return os.WriteFile(path, []byte(pkg+"=="+ver+"\n"), 0644)
	}
	lines := strings.Split(string(raw), "\n")
	replaced := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := reqLineRE.FindStringSubmatch(trimmed)
		if len(m) >= 2 && strings.EqualFold(m[1], pkg) {
			lines[i] = pkg + "==" + ver
			replaced = true
			break
		}
	}
	if !replaced {
		lines = append(lines, pkg+"=="+ver)
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0644)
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
