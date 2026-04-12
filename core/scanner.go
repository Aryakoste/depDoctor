package core

// ScanOrchestrator runs all active plugins over a project path and merges
// results. Both the CLI (cmd/depdoctor) and the web daemon (cmd/depdoctord)
// call this so the scanning pipeline stays single-sourced.
//
// The OSV query function is injected to avoid a circular import between
// core and osv.
type ScanOrchestrator struct {
	Plugins []Plugin
	// OSVQuery receives a list of deps and the ecosystem and returns OSV vulns.
	// Pass nil to skip OSV fallback (tests).
	OSVQuery func(deps []Dependency, eco Ecosystem) ([]Vuln, error)
	// Logger is called for non-fatal warnings during scanning. May be nil.
	Logger func(format string, args ...any)
}

// Run detects active ecosystems, scans each one, queries OSV as a fallback,
// merges, and returns vulns + the list of ecosystems that actually ran.
func (o *ScanOrchestrator) Run(projectRoot string) ([]Vuln, []Ecosystem, error) {
	active := make([]Plugin, 0, len(o.Plugins))
	for _, p := range o.Plugins {
		if p.Detect(projectRoot) {
			active = append(active, p)
		}
	}

	var (
		allVulns []Vuln
		ecos     []Ecosystem
	)
	for _, p := range active {
		ecos = append(ecos, p.Name())
		scanRes, err := p.Scan(projectRoot)
		if err != nil {
			o.warn("scan %s: %v", p.Name(), err)
			continue
		}

		var osvVulns []Vuln
		if o.OSVQuery != nil && len(scanRes.Dependencies) > 0 {
			osvVulns, err = o.OSVQuery(scanRes.Dependencies, p.Name())
			if err != nil {
				o.warn("osv query %s: %v", p.Name(), err)
			}
		}
		allVulns = append(allVulns, mergeVulns(scanRes.NativeVulns, osvVulns)...)
	}
	return allVulns, ecos, nil
}

// PlanAll routes each vuln to its ecosystem's Plan method.
func (o *ScanOrchestrator) PlanAll(projectRoot string, vulns []Vuln) []FixPlan {
	byEco := map[Ecosystem]Plugin{}
	for _, p := range o.Plugins {
		byEco[p.Name()] = p
	}
	out := make([]FixPlan, 0, len(vulns))
	for _, v := range vulns {
		if p, ok := byEco[v.Ecosystem]; ok {
			out = append(out, p.Plan(projectRoot, v))
		}
	}
	return out
}

// ApplyPlan routes a plan to the right plugin and returns the result.
func (o *ScanOrchestrator) ApplyPlan(projectRoot string, plan FixPlan, dryRun bool) ApplyResult {
	for _, p := range o.Plugins {
		if p.Name() == plan.Ecosystem {
			return p.Apply(projectRoot, plan, dryRun)
		}
	}
	return ApplyResult{VulnID: plan.VulnID, Error: "no plugin for ecosystem " + string(plan.Ecosystem)}
}

// EcoDeps groups the installed dependency list from a single plugin/ecosystem.
type EcoDeps struct {
	Ecosystem Ecosystem
	Deps      []Dependency
}

// ListDependencies runs detect+scan for every active plugin and returns the full
// installed dependency graph without performing vulnerability queries or OSV lookups.
func (o *ScanOrchestrator) ListDependencies(projectRoot string) ([]EcoDeps, error) {
	var out []EcoDeps
	for _, p := range o.Plugins {
		if !p.Detect(projectRoot) {
			continue
		}
		res, err := p.Scan(projectRoot)
		if err != nil {
			o.warn("scan %s: %v", p.Name(), err)
			continue
		}
		if len(res.Dependencies) > 0 {
			out = append(out, EcoDeps{Ecosystem: p.Name(), Deps: res.Dependencies})
		}
	}
	return out, nil
}

func (o *ScanOrchestrator) warn(format string, args ...any) {
	if o.Logger != nil {
		o.Logger(format, args...)
	}
}

// mergeVulns prefers native entries when IDs collide.
// Duplicates osv.Merge locally so core stays importable without a cycle.
func mergeVulns(native, osv []Vuln) []Vuln {
	seen := map[string]bool{}
	out := make([]Vuln, 0, len(native)+len(osv))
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
