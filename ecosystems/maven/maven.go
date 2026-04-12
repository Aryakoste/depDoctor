package maven

import (
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/aryakoste/depdoctor/core"
)

type Plugin struct{}

func New() *Plugin { return &Plugin{} }

func (p *Plugin) Name() core.Ecosystem { return core.EcoMaven }

func (p *Plugin) Detect(root string) bool {
	_, err := os.Stat(filepath.Join(root, "pom.xml"))
	return err == nil
}

func (p *Plugin) Scan(root string) (core.ScanResult, error) {
	var out core.ScanResult
	direct, err := parsePom(root)
	if err != nil {
		return out, err
	}
	for _, d := range direct {
		out.Dependencies = append(out.Dependencies, core.Dependency{
			Name: d.groupArtifact(), Version: d.Version, IsDirect: true,
		})
	}
	// Also try to resolve the full tree via `mvn dependency:list`
	if full, err := listMavenTree(root, direct); err == nil && len(full) > 0 {
		out.Dependencies = full
	}
	// No great native advisory source for Maven without OWASP plugin setup,
	// so we rely on OSV fallback entirely. That's fine — OSV covers Maven well.
	return out, nil
}

func (p *Plugin) Plan(root string, v core.Vuln) core.FixPlan {
	plan := core.FixPlan{
		VulnID:      v.ID,
		Ecosystem:   core.EcoMaven,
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
		plan.FileChanges = []core.FileChange{{
			File:        "pom.xml",
			Description: fmt.Sprintf("set <version> of %s to %s", v.Package, v.FixedIn),
		}}

	case v.IsDirect && core.IsMajorBump(v.Version, v.FixedIn):
		plan.Strategy = core.StrategyMajorUpgrade
		plan.BreakingNote = fmt.Sprintf("Major bump %s → %s. Review Maven artifact changelog.", v.Version, v.FixedIn)

	default:
		// Transitive: add <dependencyManagement> pin.
		plan.Strategy = core.StrategyOverride
		plan.FileChanges = []core.FileChange{{
			File:        "pom.xml",
			Description: fmt.Sprintf("add <dependencyManagement> entry pinning %s to %s", v.Package, v.FixedIn),
		}}
		if len(v.ParentChain) > 0 {
			plan.BreakingNote = "Via: " + strings.Join(v.ParentChain, " → ")
		}
	}

	plan.CanAutoApply = core.AutoApplyable(plan.Risk, plan.Strategy)
	return plan
}

func (p *Plugin) Apply(root string, plan core.FixPlan, dryRun bool) core.ApplyResult {
	res := core.ApplyResult{VulnID: plan.VulnID, Package: plan.Package, Ecosystem: core.EcoMaven}
	if !plan.CanAutoApply {
		res.Error = "plan requires manual review"
		return res
	}

	pomPath := filepath.Join(root, "pom.xml")
	switch plan.Strategy {
	case core.StrategyDirectBump:
		if dryRun {
			res.Applied = append(res.Applied, fmt.Sprintf("[dry-run] bump %s to %s in pom.xml", plan.Package, plan.ToVersion))
		} else {
			if err := bumpVersionInPom(pomPath, plan.Package, plan.ToVersion); err != nil {
				res.Error = err.Error()
				return res
			}
			res.Applied = append(res.Applied, "updated pom.xml")
		}
	case core.StrategyOverride:
		if dryRun {
			res.Applied = append(res.Applied, fmt.Sprintf("[dry-run] add dependencyManagement pin for %s @ %s", plan.Package, plan.ToVersion))
		} else {
			if err := addDepMgmtPin(pomPath, plan.Package, plan.ToVersion); err != nil {
				res.Error = err.Error()
				return res
			}
			res.Applied = append(res.Applied, "added dependencyManagement pin in pom.xml")
		}
	}
	res.Success = true
	res.RollbackCmd = "git checkout -- pom.xml"
	return res
}

// -- helpers --

type mavenDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

func (d mavenDep) groupArtifact() string {
	return d.GroupID + ":" + d.ArtifactID
}

type pomXML struct {
	XMLName      xml.Name `xml:"project"`
	Dependencies struct {
		Dependency []mavenDep `xml:"dependency"`
	} `xml:"dependencies"`
}

func parsePom(root string) ([]mavenDep, error) {
	raw, err := os.ReadFile(filepath.Join(root, "pom.xml"))
	if err != nil {
		return nil, err
	}
	var pom pomXML
	if err := xml.Unmarshal(raw, &pom); err != nil {
		return nil, err
	}
	return pom.Dependencies.Dependency, nil
}

func listMavenTree(root string, directs []mavenDep) ([]core.Dependency, error) {
	// `mvn dependency:list -DoutputFile=... -DoutputAbsoluteArtifactFilename=false`
	// We ask it to write to stdout via -q + -DoutputFile=/dev/stdout equivalent:
	cmd := exec.Command("mvn", "-q", "dependency:list", "-DincludeScope=runtime")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	directSet := map[string]bool{}
	for _, d := range directs {
		directSet[d.groupArtifact()] = true
	}
	var deps []core.Dependency
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		// lines look like: "org.foo:bar:jar:1.2.3:compile"
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 5 {
			continue
		}
		name := parts[0] + ":" + parts[1]
		ver := parts[3]
		deps = append(deps, core.Dependency{
			Name: name, Version: ver, IsDirect: directSet[name],
		})
	}
	return deps, nil
}

// bumpVersionInPom does a targeted string replacement inside the <dependency>
// block matching the groupId:artifactId. This is deliberately line-based to
// preserve formatting and comments that a full XML round-trip would destroy.
func bumpVersionInPom(path, pkg, newVer string) error {
	parts := strings.SplitN(pkg, ":", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid maven coordinate: %s", pkg)
	}
	groupID, artifactID := parts[0], parts[1]

	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	content := string(raw)

	// Find a <dependency> block containing the matching groupId+artifactId,
	// then replace its <version>…</version>.
	blocks := strings.Split(content, "<dependency>")
	for i := 1; i < len(blocks); i++ {
		end := strings.Index(blocks[i], "</dependency>")
		if end < 0 {
			continue
		}
		block := blocks[i][:end]
		if strings.Contains(block, "<groupId>"+groupID+"</groupId>") &&
			strings.Contains(block, "<artifactId>"+artifactID+"</artifactId>") {
			newBlock := replaceTag(block, "version", newVer)
			blocks[i] = newBlock + blocks[i][end:]
		}
	}
	return os.WriteFile(path, []byte(strings.Join(blocks, "<dependency>")), 0644)
}

func replaceTag(s, tag, newVal string) string {
	openTag := "<" + tag + ">"
	closeTag := "</" + tag + ">"
	i := strings.Index(s, openTag)
	if i < 0 {
		return s + "    " + openTag + newVal + closeTag + "\n"
	}
	j := strings.Index(s[i:], closeTag)
	if j < 0 {
		return s
	}
	return s[:i+len(openTag)] + newVal + s[i+j:]
}

// addDepMgmtPin inserts a <dependencyManagement> entry (creating the block if absent).
func addDepMgmtPin(path, pkg, ver string) error {
	parts := strings.SplitN(pkg, ":", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid maven coordinate: %s", pkg)
	}
	groupID, artifactID := parts[0], parts[1]

	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	content := string(raw)

	entry := fmt.Sprintf(`        <dependency>
            <groupId>%s</groupId>
            <artifactId>%s</artifactId>
            <version>%s</version>
        </dependency>
`, groupID, artifactID, ver)

	if strings.Contains(content, "<dependencyManagement>") {
		// Insert inside existing <dependencies> inside <dependencyManagement>.
		marker := "<dependencyManagement>"
		idx := strings.Index(content, marker)
		depsIdx := strings.Index(content[idx:], "<dependencies>")
		if depsIdx < 0 {
			return fmt.Errorf("malformed dependencyManagement block")
		}
		insertAt := idx + depsIdx + len("<dependencies>") + 1
		content = content[:insertAt] + "\n" + entry + content[insertAt:]
	} else {
		// Create a new block before </project>.
		block := fmt.Sprintf(`    <dependencyManagement>
        <dependencies>
%s        </dependencies>
    </dependencyManagement>
`, entry)
		content = strings.Replace(content, "</project>", block+"</project>", 1)
	}
	return os.WriteFile(path, []byte(content), 0644)
}
