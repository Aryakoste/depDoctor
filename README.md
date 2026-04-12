# depdoctor

Surgical dependency vulnerability scanner and fixer for polyglot projects. Two binaries:

- **`depdoctor`** — CLI for scanning, planning, and applying fixes
- **`depdoctord`** — local web dashboard with project history, one-click fixes, and printable reports

Supports **npm, Go modules, Maven, and Python** out of the box.

## Quick start

```bash
# Build both binaries
go build -o depdoctor  ./cmd/depdoctor
go build -o depdoctord ./cmd/depdoctord

# CLI: scan a project
./depdoctor /path/to/project

# Dashboard: launch the local web UI
./depdoctord
# → open http://127.0.0.1:7777
```

## CLI usage

```bash
depdoctor /path/to/project                  # scan + report
depdoctor /path/to/project --explain        # add AI explanations (needs ANTHROPIC_API_KEY)
depdoctor /path/to/project --fix --dry-run  # preview fixes
depdoctor /path/to/project --fix            # apply low/moderate-risk fixes
depdoctor /path/to/project --only npm       # restrict to one ecosystem
depdoctor /path/to/project --json           # JSON output for CI
```

Exit code is 1 if vulns are found and `--fix` wasn't used — drops straight into CI.

## Dashboard usage

```bash
depdoctord                          # listens on 127.0.0.1:7777
depdoctord -addr :8080              # custom port
depdoctord -db /tmp/test.db         # custom database file
```

Database is created at `~/.depdoctor/depdoctor.db` by default. SQLite, single file, fully portable.

### Features

- **Multi-project** — add as many local projects as you want
- **Cross-ecosystem dashboard** — npm, Go, Maven, Python in one view
- **History tracking** — every scan is stored; sparkline shows trend over time
- **One-click fixes** — preview (dry-run) or apply directly from the UI; audit trail recorded
- **Printable PDF reports** — open the report view, hit ⌘P / Ctrl+P, save as PDF

### Architecture

```
┌────────────────┐         ┌────────────────┐
│   depdoctor    │         │  depdoctord    │
│      (CLI)     │         │  (web daemon)  │
└────────┬───────┘         └────────┬───────┘
         │                          │
         │                          ▼
         │                  ┌──────────────┐
         │                  │   storage    │  ← SQLite (~/.depdoctor/)
         │                  │   (db.go)    │
         │                  └──────┬───────┘
         ▼                         │
┌───────────────────────────────────────────┐
│      core.ScanOrchestrator (shared)       │
└───┬───────────────────────────────────┬───┘
    │                                   │
    ▼                                   ▼
┌─────────────────────┐         ┌──────────────┐
│  ecosystems plugins │         │   osv.Query  │
│  npm│go│maven│python│         │  (api.osv.dev)│
└─────────────────────┘         └──────────────┘
```

The CLI and daemon share `core.ScanOrchestrator` so they can never drift. Add a new ecosystem in `ecosystems/` and both pick it up automatically.

## Supported ecosystems

| Ecosystem | Manifest                              | Native scanner | Override mechanism                |
|-----------|---------------------------------------|----------------|-----------------------------------|
| npm       | `package.json` / `package-lock.json`  | `npm audit`    | `overrides` block                 |
| Go        | `go.mod`                              | `govulncheck`  | `require` pin in `go.mod`         |
| Maven     | `pom.xml`                             | (OSV only)     | `<dependencyManagement>` block    |
| Python    | `requirements.txt` / `pyproject.toml` | `pip-audit`    | direct pin in `requirements.txt`  |

OSV.dev is queried for every ecosystem as a unifying advisory source. Native scanners win on collisions; OSV fills the gaps.

## Phase status

- **Phase 1.5** ✓ — multi-ecosystem CLI with full fix engine
- **Phase 2a** ✓ — local web dashboard, multi-project, history, one-click apply, PDF
- **Phase 2b** — GitHub OAuth, hosted SaaS, scheduled scans, encrypted token storage *(next round)*

## Requirements

- Go 1.22+
- Native scanners (`npm`, `govulncheck`, `pip-audit`) are **optional** — OSV fallback covers you
- `ANTHROPIC_API_KEY` only needed for `--explain`

## Module path

Update `github.com/aryakoste/depdoctor` in `go.mod` and all import lines to your real GitHub path before publishing.
