package core

// Ecosystem identifies a package registry / language.
type Ecosystem string

const (
	EcoNpm    Ecosystem = "npm"
	EcoGo     Ecosystem = "go"
	EcoMaven  Ecosystem = "Maven"
	EcoPyPI   Ecosystem = "PyPI"
)

// Vuln is the canonical vulnerability record, ecosystem-agnostic.
type Vuln struct {
	ID          string    `json:"id"`           // OSV/GHSA/CVE id
	Ecosystem   Ecosystem `json:"ecosystem"`
	Package     string    `json:"package"`
	Version     string    `json:"version"`      // installed version
	FixedIn     string    `json:"fixed_in"`     // first patched version, "" if none
	Severity    string    `json:"severity"`     // low | moderate | high | critical
	Title       string    `json:"title"`
	URL         string    `json:"url"`
	IsDirect    bool      `json:"is_direct"`
	ParentChain []string  `json:"parent_chain"` // transitive path, root first
	Source      string    `json:"source"`       // "osv" | "npm-audit" | "govulncheck" | ...
}

// Strategy describes how a fix will be applied.
type Strategy string

const (
	StrategyDirectBump   Strategy = "direct_bump"
	StrategyOverride     Strategy = "override"     // npm overrides / maven dependencyManagement / go replace
	StrategyMajorUpgrade Strategy = "major_upgrade"
	StrategyManual       Strategy = "manual"
)

type RiskLevel string

const (
	RiskLow      RiskLevel = "low"
	RiskModerate RiskLevel = "moderate"
	RiskHigh     RiskLevel = "high"
	RiskUnknown  RiskLevel = "unknown"
)

// FileChange is a descriptive record of an edit the applier will perform.
// The actual edit logic is ecosystem-specific (JSON patch, XML patch, line edit).
type FileChange struct {
	File        string `json:"file"`
	Description string `json:"description"` // human-readable
}

// FixPlan is one vulnerability's resolution plan.
type FixPlan struct {
	VulnID       string       `json:"vuln_id"`
	Ecosystem    Ecosystem    `json:"ecosystem"`
	Package      string       `json:"package"`
	FromVersion  string       `json:"from_version"`
	ToVersion    string       `json:"to_version"`
	Strategy     Strategy     `json:"strategy"`
	Risk         RiskLevel    `json:"risk"`
	BreakingNote string       `json:"breaking_note,omitempty"`
	Commands     []string     `json:"commands"`
	FileChanges  []FileChange `json:"file_changes"`
	CanAutoApply bool         `json:"can_auto_apply"`
}

type ApplyResult struct {
	VulnID      string   `json:"vuln_id"`
	Package     string   `json:"package"`
	Ecosystem   Ecosystem `json:"ecosystem"`
	Success     bool     `json:"success"`
	Applied     []string `json:"applied"`
	Error       string   `json:"error,omitempty"`
	RollbackCmd string   `json:"rollback_cmd,omitempty"`
}

// Ecosystem plugin interface. Every language implementation satisfies this.
type Plugin interface {
	Name() Ecosystem

	// Detect returns true if this ecosystem applies to the given project root
	// (e.g. npm detects package.json, maven detects pom.xml).
	Detect(projectRoot string) bool

	// Scan returns installed direct + transitive dependencies and any vulns
	// the native tooling found. If the native tool isn't available or fails,
	// it should return an empty vuln list and no error — OSV fallback will run.
	Scan(projectRoot string) (ScanResult, error)

	// Plan builds a FixPlan for a single vuln in this ecosystem.
	Plan(projectRoot string, v Vuln) FixPlan

	// Apply executes the plan on disk. Honors dryRun.
	Apply(projectRoot string, plan FixPlan, dryRun bool) ApplyResult
}

// ScanResult is what each plugin returns from Scan().
type ScanResult struct {
	// Dependencies is the full installed set, used by the OSV fallback
	// to query OSV.dev for vulns if native scanning found nothing.
	Dependencies []Dependency
	// NativeVulns are vulns reported by the native tool (npm audit, govulncheck, etc).
	// These are trusted and merged with OSV results by ID.
	NativeVulns []Vuln
}

// Dependency is a single installed package at a resolved version.
type Dependency struct {
	Name        string
	Version     string
	IsDirect    bool
	ParentChain []string
}
