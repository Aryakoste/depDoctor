package web

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/aryakoste/depdoctor/core"
	"github.com/aryakoste/depdoctor/explain"
	"github.com/aryakoste/depdoctor/pdf"
	"github.com/aryakoste/depdoctor/storage"
)

// localUserID is the singleton user used in Phase 2a local mode.
// Phase 2b replaces this with session-based auth.
const localUserID int64 = 1

// Server holds the dependencies needed to serve HTTP requests.
type Server struct {
	DB           *storage.DB
	Orchestrator *core.ScanOrchestrator
	Explainer    *explain.Explainer
	// pages holds one parsed template set per page. Each set contains layout
	// plus exactly one content-defining file so "content" doesn't collide.
	pages map[string]*template.Template
	// partials holds templates used for HTMX swaps that render only a fragment.
	partials *template.Template
}

// New builds a Server and pre-parses all templates.
func New(db *storage.DB, orch *core.ScanOrchestrator, ex *explain.Explainer) (*Server, error) {
	funcs := template.FuncMap{
		"ecoClass":      ecoClass,
		"depID":         depSafeID,
		"maturityColor": maturityColor,
	}
	layout := "templates/layout.html"
	pages := map[string]string{
		"projects_index.html":    "templates/projects_index.html",
		"project_detail.html":    "templates/project_detail.html",
		"deps_intelligence.html": "templates/deps_intelligence.html",
	}
	s := &Server{DB: db, Orchestrator: orch, Explainer: ex, pages: map[string]*template.Template{}}
	for name, path := range pages {
		t, err := template.New("").Funcs(funcs).ParseFS(templateFS, layout, path)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		s.pages[name] = t
	}
	// Partials: parse every page file into one set so nested templates
	// (project_list, vuln_card, apply_result, dep_card) are all reachable by name.
	partials, err := template.New("").Funcs(funcs).ParseFS(templateFS,
		"templates/projects_index.html",
		"templates/project_detail.html",
		"templates/deps_intelligence.html",
	)
	if err != nil {
		return nil, fmt.Errorf("parse partials: %w", err)
	}
	s.partials = partials
	return s, nil
}

// Router returns the HTTP mux.
func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(middleware.Logger)

	r.Get("/", s.handleIndex)

	r.Post("/projects", s.handleCreateProject)

	r.Route("/projects/{id}", func(r chi.Router) {
		r.Get("/", s.handleProjectDetail)
		r.Delete("/", s.handleDeleteProject)
		r.Post("/scan", s.handleScan)
		r.Post("/apply", s.handleApply)
		r.Get("/vulns/{vulnID}", s.handleVulnCard)
		r.Get("/vulns/{vulnID}/explain", s.handleExplainStream)
		r.Get("/report", s.handleReport)
		r.Get("/intelligence", s.handleIntelligence)
		r.Post("/intelligence/analyze", s.handleAnalyzeDep)
	})

	return r
}

// ---- view models ----

type projectListItem struct {
	Project   storage.Project
	LatestRun *storage.ScanRun
}

type historyPoint struct {
	VulnCount int
	Height    int // 0-100 for bar chart
	CritPct   int
}

type detailVM struct {
	Title     string
	Project   storage.Project
	LatestRun *storage.ScanRun
	Vulns     []vulnVM
	History   []historyPoint
	ScanAgo   string
}

type vulnVM struct {
	ProjectID int64
	CardID    string
	Vuln      core.Vuln
	Plan      *core.FixPlan
}

type depVM struct {
	ProjectID int64
	Dep       core.Dependency
	Ecosystem string // string (not core.Ecosystem) for easy template use
	HasVuln   bool
	Intel     *explain.DependencyIntel
}

type intelPageVM struct {
	Title       string
	Project     storage.Project
	Deps        []depVM
	DirectCount int
	TransCount  int
	VulnCount   int
	ExplainerOn bool
	ChartJSON   template.JS // safe JSON blob for Chart.js
}

// depChartPoint is the JSON shape sent to the client for visualization charts.
type depChartPoint struct {
	Name              string   `json:"n"`
	Ecosystem         string   `json:"eco"`
	IsDirect          bool     `json:"direct"`
	HasVuln           bool     `json:"vuln"`
	ParentChain       []string `json:"parents"`
	BundleSizeKB      int      `json:"kb"`
	SecurityScore     int      `json:"sec"`
	PerformanceImpact string   `json:"perf"`
	MaintenanceStatus string   `json:"maint"`
	License           string   `json:"lic"`
	PopularitySignal  string   `json:"pop"`
	Category          string   `json:"cat"`
	Maturity          string   `json:"mat"`
}

// ---- handlers ----

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	projects, err := s.DB.ListProjects(localUserID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var items []projectListItem
	for _, p := range projects {
		latest, _ := s.DB.LatestScanRun(p.ID)
		items = append(items, projectListItem{Project: p, LatestRun: latest})
	}
	s.render(w, "projects_index.html", map[string]any{
		"Title":    "Projects",
		"Projects": items,
	})
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	name := r.FormValue("name")
	path := r.FormValue("local_path")
	if name == "" || path == "" {
		http.Error(w, "name and local_path required", 400)
		return
	}
	if _, err := s.DB.CreateProject(localUserID, name, path); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// HTMX swaps the project list partial.
	projects, _ := s.DB.ListProjects(localUserID)
	var items []projectListItem
	for _, p := range projects {
		latest, _ := s.DB.LatestScanRun(p.ID)
		items = append(items, projectListItem{Project: p, LatestRun: latest})
	}
	s.renderPartial(w, "project_list", items)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	if err := s.DB.DeleteProject(localUserID, id); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("HX-Redirect", "/")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	proj, err := s.DB.GetProject(localUserID, id)
	if err != nil {
		http.Error(w, "project not found", 404)
		return
	}

	run, err := s.DB.StartScanRun(proj.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	vulns, ecos, scanErr := s.Orchestrator.Run(proj.LocalPath)
	if err := s.DB.FinishScanRun(run, vulns, ecos, scanErr); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	// On scan from index page: return updated project list partial.
	// On scan from detail page (hx-target=body): redirect there.
	if r.Header.Get("HX-Target") == "body" {
		w.Header().Set("HX-Redirect", fmt.Sprintf("/projects/%d", proj.ID))
		w.WriteHeader(http.StatusOK)
		return
	}

	projects, _ := s.DB.ListProjects(localUserID)
	var items []projectListItem
	for _, p := range projects {
		latest, _ := s.DB.LatestScanRun(p.ID)
		items = append(items, projectListItem{Project: p, LatestRun: latest})
	}
	s.renderPartial(w, "project_list", items)
}

func (s *Server) handleProjectDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	proj, err := s.DB.GetProject(localUserID, id)
	if err != nil {
		http.Error(w, "project not found", 404)
		return
	}

	latest, _ := s.DB.LatestScanRun(proj.ID)
	var vulns []core.Vuln
	var planByKey map[string]core.FixPlan
	if latest != nil {
		vulns, _ = s.DB.VulnsForRun(latest.ID)
		plans := s.Orchestrator.PlanAll(proj.LocalPath, vulns)
		planByKey = make(map[string]core.FixPlan, len(plans))
		for _, p := range plans {
			planByKey[p.VulnID+"|"+p.Package] = p
		}
	}

	vms := make([]vulnVM, 0, len(vulns))
	for _, v := range vulns {
		key := v.ID + "|" + v.Package
		var planPtr *core.FixPlan
		if p, ok := planByKey[key]; ok {
			pp := p
			planPtr = &pp
		}
		vms = append(vms, vulnVM{
			ProjectID: proj.ID,
			CardID:    cardID(v.ID, v.Package),
			Vuln:      v,
			Plan:      planPtr,
		})
	}

	history := buildHistory(s.DB, proj.ID)
	scanAgo := ""
	if latest != nil {
		scanAgo = humanizeAgo(time.Unix(latest.StartedAt, 0))
	}

	s.render(w, "project_detail.html", detailVM{
		Title:     proj.Name,
		Project:   *proj,
		LatestRun: latest,
		Vulns:     vms,
		History:   history,
		ScanAgo:   scanAgo,
	})
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	proj, err := s.DB.GetProject(localUserID, id)
	if err != nil {
		http.Error(w, "project not found", 404)
		return
	}
	vulnID := r.URL.Query().Get("vuln_id")
	pkg := r.URL.Query().Get("pkg")
	dryRun := r.URL.Query().Get("dry") == "1"

	// Find the vuln in the latest scan.
	latest, err := s.DB.LatestScanRun(proj.ID)
	if err != nil || latest == nil {
		http.Error(w, "no scan run", 400)
		return
	}
	vulns, _ := s.DB.VulnsForRun(latest.ID)
	var found *core.Vuln
	for i := range vulns {
		if vulns[i].ID == vulnID && vulns[i].Package == pkg {
			found = &vulns[i]
			break
		}
	}
	if found == nil {
		http.Error(w, "vuln not in latest scan", 404)
		return
	}

	plans := s.Orchestrator.PlanAll(proj.LocalPath, []core.Vuln{*found})
	if len(plans) == 0 {
		http.Error(w, "no plan", 500)
		return
	}
	res := s.Orchestrator.ApplyPlan(proj.LocalPath, plans[0], dryRun)
	_ = s.DB.RecordApply(proj.ID, res, dryRun)

	s.renderPartial(w, "apply_result", map[string]any{
		"CardID":    cardID(found.ID, found.Package),
		"ProjectID": proj.ID,
		"VulnID":    found.ID,
		"Package":   found.Package,
		"Ecosystem": found.Ecosystem,
		"Success":   res.Success,
		"DryRun":    dryRun,
		"Applied":   res.Applied,
		"Error":     res.Error,
	})
}

// handleVulnCard re-renders a single vuln card (used to dismiss apply results).
func (s *Server) handleVulnCard(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	vulnID := chi.URLParam(r, "vulnID")
	pkg := r.URL.Query().Get("pkg")

	proj, err := s.DB.GetProject(localUserID, id)
	if err != nil {
		http.Error(w, "project not found", 404)
		return
	}
	latest, _ := s.DB.LatestScanRun(proj.ID)
	if latest == nil {
		http.Error(w, "no scan", 404)
		return
	}
	vulns, _ := s.DB.VulnsForRun(latest.ID)
	for _, v := range vulns {
		if v.ID == vulnID && v.Package == pkg {
			plans := s.Orchestrator.PlanAll(proj.LocalPath, []core.Vuln{v})
			var plan *core.FixPlan
			if len(plans) > 0 {
				p := plans[0]
				plan = &p
			}
			s.renderPartial(w, "vuln_card", vulnVM{
				ProjectID: proj.ID,
				CardID:    cardID(v.ID, v.Package),
				Vuln:      v,
				Plan:      plan,
			})
			return
		}
	}
	http.Error(w, "not found", 404)
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	proj, err := s.DB.GetProject(localUserID, id)
	if err != nil {
		http.Error(w, "project not found", 404)
		return
	}
	latest, err := s.DB.LatestScanRun(proj.ID)
	if err != nil || latest == nil {
		http.Error(w, "no scan runs yet", 400)
		return
	}
	vulns, _ := s.DB.VulnsForRun(latest.ID)
	w.Header().Set("content-type", "text/html; charset=utf-8")
	_ = pdf.WritePrintableReport(w, *proj, *latest, vulns)
}

// handleIntelligence renders the dependency intelligence page for a project.
func (s *Server) handleIntelligence(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	proj, err := s.DB.GetProject(localUserID, id)
	if err != nil {
		http.Error(w, "project not found", 404)
		return
	}

	ecoDeps, _ := s.Orchestrator.ListDependencies(proj.LocalPath)

	// Build vuln set for quick lookup: "ecosystem|package" → true.
	vulnSet := map[string]bool{}
	if latest, _ := s.DB.LatestScanRun(proj.ID); latest != nil {
		if vulns, _ := s.DB.VulnsForRun(latest.ID); len(vulns) > 0 {
			for _, v := range vulns {
				vulnSet[string(v.Ecosystem)+"|"+v.Package] = true
			}
		}
	}

	var dms []depVM
	for _, ed := range ecoDeps {
		for _, dep := range ed.Deps {
			var intel *explain.DependencyIntel
			if blob, found, _ := s.DB.GetDepIntel(string(ed.Ecosystem), dep.Name); found {
				var di explain.DependencyIntel
				if json.Unmarshal([]byte(blob), &di) == nil {
					intel = &di
				}
			}
			dms = append(dms, depVM{
				ProjectID: proj.ID,
				Dep:       dep,
				Ecosystem: string(ed.Ecosystem),
				HasVuln:   vulnSet[string(ed.Ecosystem)+"|"+dep.Name],
				Intel:     intel,
			})
		}
	}

	directCount, transCount, vulnCount := 0, 0, 0
	for _, d := range dms {
		if d.Dep.IsDirect {
			directCount++
		} else {
			transCount++
		}
		if d.HasVuln {
			vulnCount++
		}
	}

	chartJSON := buildChartJSON(dms)

	s.render(w, "deps_intelligence.html", intelPageVM{
		Title:       "Intelligence — " + proj.Name,
		Project:     *proj,
		Deps:        dms,
		DirectCount: directCount,
		TransCount:  transCount,
		VulnCount:   vulnCount,
		ExplainerOn: s.Explainer != nil && s.Explainer.Enabled(),
		ChartJSON:   template.JS(chartJSON),
	})
}

// handleAnalyzeDep calls Claude for a single dependency and returns the dep_card partial.
func (s *Server) handleAnalyzeDep(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	eco := r.URL.Query().Get("eco")
	pkg := r.URL.Query().Get("pkg")
	ver := r.URL.Query().Get("ver")
	isDirect := r.URL.Query().Get("direct") == "true"
	hasVuln := r.URL.Query().Get("vuln") == "true"

	var intel *explain.DependencyIntel

	// Serve from cache when available.
	if blob, found, _ := s.DB.GetDepIntel(eco, pkg); found {
		var di explain.DependencyIntel
		if json.Unmarshal([]byte(blob), &di) == nil {
			intel = &di
		}
	}

	// Call Claude when not cached and the explainer is enabled.
	if intel == nil && s.Explainer != nil && s.Explainer.Enabled() {
		di, err := s.Explainer.AnalyzeDependency(pkg, ver, eco)
		if err == nil && di.Summary != "" {
			intelBlob, _ := json.Marshal(di)
			_ = s.DB.SaveDepIntel(eco, pkg, string(intelBlob))
			intel = &di
		}
	}

	vm := depVM{
		ProjectID: id,
		Dep: core.Dependency{
			Name:     pkg,
			Version:  ver,
			IsDirect: isDirect,
		},
		Ecosystem: eco,
		HasVuln:   hasVuln,
		Intel:     intel,
	}
	s.renderPartial(w, "dep_card", vm)
}

// ---- rendering helpers ----

func (s *Server) render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("content-type", "text/html; charset=utf-8")
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "unknown page: "+page, 500)
		return
	}
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func (s *Server) renderPartial(w http.ResponseWriter, name string, data any) {
	w.Header().Set("content-type", "text/html; charset=utf-8")
	if err := s.partials.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

// ---- template helper functions (registered in FuncMap) ----

// ecoClass returns Tailwind CSS badge classes for a given ecosystem string.
func ecoClass(eco string) string {
	switch strings.ToLower(eco) {
	case "npm":
		return "bg-red-100 text-red-700 border border-red-200"
	case "go":
		return "bg-cyan-100 text-cyan-700 border border-cyan-200"
	case "maven":
		return "bg-orange-100 text-orange-700 border border-orange-200"
	case "pypi":
		return "bg-yellow-100 text-yellow-800 border border-yellow-200"
	default:
		return "bg-slate-100 text-slate-600 border border-slate-200"
	}
}

// maturityColor returns a Tailwind text-color class for a maturity level.
func maturityColor(m string) string {
	switch m {
	case "mature":
		return "text-emerald-600"
	case "stable":
		return "text-blue-600"
	case "emerging":
		return "text-amber-600"
	case "deprecated":
		return "text-red-500"
	default:
		return "text-slate-400"
	}
}

// depSafeID sanitizes a string (e.g. a package name or ecosystem) for use as an HTML id.
func depSafeID(s string) string {
	out := make([]byte, 0, len(s))
	for _, c := range []byte(s) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			out = append(out, c)
		} else {
			out = append(out, '-')
		}
	}
	return string(out)
}

func cardID(vulnID, pkg string) string {
	out := make([]byte, 0, len(vulnID)+len(pkg)+1)
	for _, s := range []string{vulnID, "_", pkg} {
		for _, c := range []byte(s) {
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				out = append(out, c)
			} else {
				out = append(out, '-')
			}
		}
	}
	return string(out)
}

func humanizeAgo(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d hr ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}

// handleExplainStream streams a vulnerability explanation as server-sent events.
func (s *Server) handleExplainStream(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	vulnIDParam := chi.URLParam(r, "vulnID")
	pkg := r.URL.Query().Get("pkg")

	proj, err := s.DB.GetProject(localUserID, id)
	if err != nil {
		http.Error(w, "project not found", 404)
		return
	}
	latest, _ := s.DB.LatestScanRun(proj.ID)
	if latest == nil {
		http.Error(w, "no scan", 404)
		return
	}
	vulns, _ := s.DB.VulnsForRun(latest.ID)
	var found *core.Vuln
	for i := range vulns {
		if vulns[i].ID == vulnIDParam && vulns[i].Package == pkg {
			found = &vulns[i]
			break
		}
	}
	if found == nil {
		http.Error(w, "vuln not found", 404)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", 500)
		return
	}
	if s.Explainer == nil {
		fmt.Fprintf(w, "data: AI explainer not configured\n\ndata: [DONE]\n\n")
		flusher.Flush()
		return
	}
	_ = s.Explainer.ExplainStream(w, flusher.Flush, *found)
}

// buildChartJSON serialises dep view-models to a JSON array for client-side charts.
func buildChartJSON(deps []depVM) string {
	points := make([]depChartPoint, 0, len(deps))
	for _, d := range deps {
		p := depChartPoint{
			Name:        d.Dep.Name,
			Ecosystem:   d.Ecosystem,
			IsDirect:    d.Dep.IsDirect,
			HasVuln:     d.HasVuln,
			ParentChain: d.Dep.ParentChain,
		}
		if d.Intel != nil {
			p.BundleSizeKB = d.Intel.BundleSizeKB
			p.SecurityScore = d.Intel.SecurityScore
			p.PerformanceImpact = d.Intel.PerformanceImpact
			p.MaintenanceStatus = d.Intel.MaintenanceStatus
			p.License = d.Intel.License
			p.PopularitySignal = d.Intel.PopularitySignal
			p.Category = d.Intel.Category
			p.Maturity = d.Intel.Maturity
		}
		points = append(points, p)
	}
	b, _ := json.Marshal(points)
	return string(b)
}

func buildHistory(db *storage.DB, projectID int64) []historyPoint {
	runs, err := db.ListScanRuns(projectID, 30)
	if err != nil || len(runs) == 0 {
		return nil
	}
	// Runs come back newest-first; reverse for chronological chart.
	max := 1
	for _, r := range runs {
		if r.VulnCount > max {
			max = r.VulnCount
		}
	}
	points := make([]historyPoint, 0, len(runs))
	for i := len(runs) - 1; i >= 0; i-- {
		r := runs[i]
		h := int(float64(r.VulnCount) / float64(max) * 100)
		cp := 0
		if r.VulnCount > 0 {
			cp = int(float64(r.CriticalCount) / float64(r.VulnCount) * 100)
		}
		points = append(points, historyPoint{
			VulnCount: r.VulnCount, Height: h, CritPct: cp,
		})
	}
	return points
}
