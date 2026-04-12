-- depdoctor storage schema (Phase 2a, SaaS-ready)
--
-- Multi-tenant from day one: every row that belongs to a user has a user_id.
-- In Phase 2a the daemon auto-creates a single "local" user with id=1 and all
-- requests are served as that user. In Phase 2b we add real auth, GitHub OAuth,
-- and sessions without touching this schema.

CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email       TEXT UNIQUE,
    display     TEXT NOT NULL,
    github_id   TEXT,                -- populated in 2b
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    name        TEXT NOT NULL,
    local_path  TEXT,                -- absolute path for local projects
    github_repo TEXT,                -- "owner/repo" for connected repos (2b)
    created_at  INTEGER NOT NULL,
    UNIQUE(user_id, local_path),
    UNIQUE(user_id, github_repo)
);

CREATE INDEX IF NOT EXISTS idx_projects_user ON projects(user_id);

CREATE TABLE IF NOT EXISTS scan_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id      INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    started_at      INTEGER NOT NULL,
    finished_at     INTEGER,
    status          TEXT NOT NULL,   -- running | done | failed
    error           TEXT,
    ecosystems      TEXT,            -- comma-separated: "npm,go"
    vuln_count      INTEGER DEFAULT 0,
    critical_count  INTEGER DEFAULT 0,
    high_count      INTEGER DEFAULT 0,
    moderate_count  INTEGER DEFAULT 0,
    low_count       INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_scan_runs_project ON scan_runs(project_id, started_at DESC);

-- Vulnerability snapshot per scan run.
-- We store the full vuln JSON blob so history diffing is trivial (compare sets).
CREATE TABLE IF NOT EXISTS scan_vulns (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    vuln_id     TEXT NOT NULL,     -- OSV/GHSA/CVE id
    ecosystem   TEXT NOT NULL,
    package     TEXT NOT NULL,
    version     TEXT,
    fixed_in    TEXT,
    severity    TEXT,
    title       TEXT,
    url         TEXT,
    is_direct   INTEGER DEFAULT 0,
    blob        TEXT NOT NULL      -- full core.Vuln as JSON
);

CREATE INDEX IF NOT EXISTS idx_scan_vulns_run ON scan_vulns(scan_run_id);
CREATE INDEX IF NOT EXISTS idx_scan_vulns_id  ON scan_vulns(vuln_id, package);

-- Apply events: audit trail of every fix attempted via the dashboard.
CREATE TABLE IF NOT EXISTS apply_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    vuln_id     TEXT NOT NULL,
    package     TEXT NOT NULL,
    ecosystem   TEXT NOT NULL,
    dry_run     INTEGER NOT NULL,
    success     INTEGER NOT NULL,
    applied     TEXT,               -- JSON array of strings
    error       TEXT,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_apply_events_project ON apply_events(project_id, created_at DESC);

-- AI-generated intelligence cache for individual packages.
-- Keyed by (ecosystem, package); staleness is enforced at read time (7-day TTL).
CREATE TABLE IF NOT EXISTS dep_intelligence (
    ecosystem   TEXT NOT NULL,
    package     TEXT NOT NULL,
    blob        TEXT NOT NULL,   -- JSON DependencyIntel
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, package)
);
