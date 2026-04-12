package pdf

import (
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/aryakoste/depdoctor/core"
	"github.com/aryakoste/depdoctor/storage"
)

// WritePrintableReport renders a print-optimized HTML report that the user's
// browser converts to PDF via File → Print → Save as PDF.
//
// This is the pragmatic local-first approach — no headless Chrome, no CGo
// PDF libs, no 30MB binary bloat. The HTML is styled with @media print so
// the browser output is clean.
func WritePrintableReport(w io.Writer, p storage.Project, run storage.ScanRun, vulns []core.Vuln) error {
	// Sort vulns by severity desc then package.
	order := map[string]int{"critical": 0, "high": 1, "moderate": 2, "low": 3, "unknown": 4, "": 5}
	sort.Slice(vulns, func(i, j int) bool {
		oi, oj := order[vulns[i].Severity], order[vulns[j].Severity]
		if oi != oj {
			return oi < oj
		}
		return vulns[i].Package < vulns[j].Package
	})

	data := reportData{
		Project:     p,
		Run:         run,
		Vulns:       vulns,
		GeneratedAt: time.Now().Format("2006-01-02 15:04"),
		RunDate:     time.Unix(run.StartedAt, 0).Format("2006-01-02 15:04"),
	}
	return reportTmpl.Execute(w, data)
}

type reportData struct {
	Project     storage.Project
	Run         storage.ScanRun
	Vulns       []core.Vuln
	GeneratedAt string
	RunDate     string
}

var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"upper": strings.ToUpper,
	"join":  func(s []string) string { return strings.Join(s, " → ") },
}).Parse(reportHTML))

const reportHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>depdoctor report — {{.Project.Name}}</title>
<style>
  :root {
    --red: #c0392b; --orange: #e67e22; --yellow: #d4ac0d; --green: #27ae60;
    --ink: #1a1a1a; --muted: #6b7280; --line: #e5e7eb;
  }
  * { box-sizing: border-box; }
  body {
    font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    color: var(--ink); max-width: 820px; margin: 32px auto; padding: 0 24px;
  }
  h1 { font-size: 22px; margin: 0 0 4px; }
  h2 { font-size: 16px; margin: 24px 0 8px; border-bottom: 1px solid var(--line); padding-bottom: 4px; }
  .meta { color: var(--muted); font-size: 12px; margin-bottom: 24px; }
  .summary { display: flex; gap: 16px; margin: 16px 0 28px; }
  .stat { flex: 1; padding: 12px; border: 1px solid var(--line); border-radius: 6px; text-align: center; }
  .stat .n { font-size: 24px; font-weight: 600; display: block; }
  .stat .l { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .stat.critical .n { color: var(--red); }
  .stat.high     .n { color: var(--orange); }
  .stat.moderate .n { color: var(--yellow); }
  .stat.low      .n { color: var(--green); }
  .vuln {
    border: 1px solid var(--line); border-radius: 6px; padding: 12px 14px;
    margin-bottom: 10px; page-break-inside: avoid;
  }
  .vuln .head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; }
  .pkg { font-weight: 600; font-family: ui-monospace, "SF Mono", Menlo, monospace; }
  .sev { font-size: 10px; padding: 2px 8px; border-radius: 3px; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600; color: #fff; }
  .sev.critical { background: var(--red); }
  .sev.high     { background: var(--orange); }
  .sev.moderate { background: var(--yellow); color: #000; }
  .sev.low      { background: var(--green); }
  .sev.unknown  { background: var(--muted); }
  .title { margin-top: 4px; }
  .via { color: var(--muted); font-size: 12px; margin-top: 4px; }
  .fix { margin-top: 8px; padding: 8px 10px; background: #f9fafb; border-radius: 4px; font-size: 12px; }
  .fix b { font-family: ui-monospace, "SF Mono", Menlo, monospace; }
  .empty { color: var(--muted); font-style: italic; padding: 24px; text-align: center; }
  @media print {
    body { margin: 12mm; max-width: none; }
    .vuln { page-break-inside: avoid; }
    h2 { page-break-after: avoid; }
    .no-print { display: none; }
  }
  .no-print {
    margin: 16px 0; padding: 12px; background: #eff6ff; border-left: 3px solid #3b82f6; border-radius: 4px; font-size: 13px;
  }
</style>
</head>
<body>

<div class="no-print">
  <strong>To save as PDF:</strong> use your browser's Print dialog (⌘P / Ctrl+P) then choose "Save as PDF". This message and the dashboard chrome will be hidden automatically.
</div>

<h1>depdoctor — {{.Project.Name}}</h1>
<div class="meta">
  Path: <code>{{.Project.LocalPath}}</code><br>
  Scan run: {{.RunDate}} · Ecosystems: {{.Run.Ecosystems}} · Report generated: {{.GeneratedAt}}
</div>

<div class="summary">
  <div class="stat"><span class="n">{{.Run.VulnCount}}</span><span class="l">total</span></div>
  <div class="stat critical"><span class="n">{{.Run.CriticalCount}}</span><span class="l">critical</span></div>
  <div class="stat high"><span class="n">{{.Run.HighCount}}</span><span class="l">high</span></div>
  <div class="stat moderate"><span class="n">{{.Run.ModerateCount}}</span><span class="l">moderate</span></div>
  <div class="stat low"><span class="n">{{.Run.LowCount}}</span><span class="l">low</span></div>
</div>

<h2>Findings</h2>
{{if not .Vulns}}
  <p class="empty">✓ No vulnerabilities found.</p>
{{else}}
  {{range .Vulns}}
  <div class="vuln">
    <div class="head">
      <span class="pkg">{{.Ecosystem}}/{{.Package}} @ {{.Version}}</span>
      <span class="sev {{if .Severity}}{{.Severity}}{{else}}unknown{{end}}">{{if .Severity}}{{upper .Severity}}{{else}}UNKNOWN{{end}}</span>
    </div>
    {{if .Title}}<div class="title">{{.Title}}</div>{{end}}
    {{if and (not .IsDirect) .ParentChain}}<div class="via">via: {{join .ParentChain}}</div>{{end}}
    {{if .FixedIn}}<div class="fix">Fix available: upgrade to <b>{{.FixedIn}}</b></div>{{end}}
  </div>
  {{end}}
{{end}}

</body>
</html>
`
