package storage

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aryakoste/depdoctor/core"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

// DB wraps *sql.DB with domain-specific helpers.
type DB struct {
	conn *sql.DB
}

// Open opens (or creates) the SQLite database at the given path.
// Pass "" to use the default ~/.depdoctor/depdoctor.db location.
func Open(path string) (*DB, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir := filepath.Join(home, ".depdoctor")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "depdoctor.db")
	}
	conn, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	if _, err := conn.Exec(schemaSQL); err != nil {
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	db := &DB{conn: conn}
	if err := db.ensureLocalUser(); err != nil {
		return nil, err
	}
	return db, nil
}

func (d *DB) Close() error { return d.conn.Close() }

// ensureLocalUser creates a singleton user with id=1 used in local mode.
func (d *DB) ensureLocalUser() error {
	_, err := d.conn.Exec(`INSERT OR IGNORE INTO users (id, display, created_at) VALUES (1, 'local', ?)`, time.Now().Unix())
	return err
}

// ---- Projects ----

type Project struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	Name       string `json:"name"`
	LocalPath  string `json:"local_path"`
	GitHubRepo string `json:"github_repo,omitempty"`
	CreatedAt  int64  `json:"created_at"`
}

func (d *DB) CreateProject(userID int64, name, localPath string) (*Project, error) {
	abs, err := filepath.Abs(localPath)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	res, err := d.conn.Exec(
		`INSERT INTO projects (user_id, name, local_path, created_at) VALUES (?, ?, ?, ?)`,
		userID, name, abs, now,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Project{ID: id, UserID: userID, Name: name, LocalPath: abs, CreatedAt: now}, nil
}

func (d *DB) ListProjects(userID int64) ([]Project, error) {
	rows, err := d.conn.Query(
		`SELECT id, user_id, name, COALESCE(local_path,''), COALESCE(github_repo,''), created_at
		 FROM projects WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		var p Project
		if err := rows.Scan(&p.ID, &p.UserID, &p.Name, &p.LocalPath, &p.GitHubRepo, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *DB) GetProject(userID, id int64) (*Project, error) {
	row := d.conn.QueryRow(
		`SELECT id, user_id, name, COALESCE(local_path,''), COALESCE(github_repo,''), created_at
		 FROM projects WHERE id = ? AND user_id = ?`, id, userID)
	var p Project
	if err := row.Scan(&p.ID, &p.UserID, &p.Name, &p.LocalPath, &p.GitHubRepo, &p.CreatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

func (d *DB) DeleteProject(userID, id int64) error {
	_, err := d.conn.Exec(`DELETE FROM projects WHERE id = ? AND user_id = ?`, id, userID)
	return err
}

// ---- Scan runs ----

type ScanRun struct {
	ID            int64  `json:"id"`
	ProjectID     int64  `json:"project_id"`
	StartedAt     int64  `json:"started_at"`
	FinishedAt    int64  `json:"finished_at"`
	Status        string `json:"status"`
	Error         string `json:"error,omitempty"`
	Ecosystems    string `json:"ecosystems"`
	VulnCount     int    `json:"vuln_count"`
	CriticalCount int    `json:"critical_count"`
	HighCount     int    `json:"high_count"`
	ModerateCount int    `json:"moderate_count"`
	LowCount      int    `json:"low_count"`
}

func (d *DB) StartScanRun(projectID int64) (*ScanRun, error) {
	now := time.Now().Unix()
	res, err := d.conn.Exec(
		`INSERT INTO scan_runs (project_id, started_at, status) VALUES (?, ?, 'running')`,
		projectID, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &ScanRun{ID: id, ProjectID: projectID, StartedAt: now, Status: "running"}, nil
}

func (d *DB) FinishScanRun(run *ScanRun, vulns []core.Vuln, ecosystems []core.Ecosystem, runErr error) error {
	run.FinishedAt = time.Now().Unix()
	if runErr != nil {
		run.Status = "failed"
		run.Error = runErr.Error()
	} else {
		run.Status = "done"
	}

	ecoStrs := make([]string, len(ecosystems))
	for i, e := range ecosystems {
		ecoStrs[i] = string(e)
	}
	run.Ecosystems = joinComma(ecoStrs)
	run.VulnCount = len(vulns)
	for _, v := range vulns {
		switch v.Severity {
		case "critical":
			run.CriticalCount++
		case "high":
			run.HighCount++
		case "moderate", "medium":
			run.ModerateCount++
		case "low":
			run.LowCount++
		}
	}

	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.Exec(
		`UPDATE scan_runs SET finished_at=?, status=?, error=?, ecosystems=?,
			vuln_count=?, critical_count=?, high_count=?, moderate_count=?, low_count=?
		 WHERE id=?`,
		run.FinishedAt, run.Status, run.Error, run.Ecosystems,
		run.VulnCount, run.CriticalCount, run.HighCount, run.ModerateCount, run.LowCount,
		run.ID)
	if err != nil {
		return err
	}

	stmt, err := tx.Prepare(
		`INSERT INTO scan_vulns (scan_run_id, vuln_id, ecosystem, package, version,
			fixed_in, severity, title, url, is_direct, blob)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, v := range vulns {
		blob, _ := json.Marshal(v)
		direct := 0
		if v.IsDirect {
			direct = 1
		}
		if _, err := stmt.Exec(run.ID, v.ID, string(v.Ecosystem), v.Package, v.Version,
			v.FixedIn, v.Severity, v.Title, v.URL, direct, string(blob)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) LatestScanRun(projectID int64) (*ScanRun, error) {
	row := d.conn.QueryRow(
		`SELECT id, project_id, started_at, COALESCE(finished_at,0), status, COALESCE(error,''),
			COALESCE(ecosystems,''), vuln_count, critical_count, high_count, moderate_count, low_count
		 FROM scan_runs WHERE project_id = ? ORDER BY started_at DESC LIMIT 1`, projectID)
	return scanRunFromRow(row)
}

func (d *DB) ListScanRuns(projectID int64, limit int) ([]ScanRun, error) {
	rows, err := d.conn.Query(
		`SELECT id, project_id, started_at, COALESCE(finished_at,0), status, COALESCE(error,''),
			COALESCE(ecosystems,''), vuln_count, critical_count, high_count, moderate_count, low_count
		 FROM scan_runs WHERE project_id = ? ORDER BY started_at DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanRun
	for rows.Next() {
		var r ScanRun
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.StartedAt, &r.FinishedAt, &r.Status, &r.Error,
			&r.Ecosystems, &r.VulnCount, &r.CriticalCount, &r.HighCount, &r.ModerateCount, &r.LowCount); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) VulnsForRun(runID int64) ([]core.Vuln, error) {
	rows, err := d.conn.Query(`SELECT blob FROM scan_vulns WHERE scan_run_id = ?`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Vuln
	for rows.Next() {
		var blob string
		if err := rows.Scan(&blob); err != nil {
			return nil, err
		}
		var v core.Vuln
		if err := json.Unmarshal([]byte(blob), &v); err != nil {
			continue
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type scanRowScanner interface {
	Scan(dest ...any) error
}

func scanRunFromRow(row scanRowScanner) (*ScanRun, error) {
	var r ScanRun
	if err := row.Scan(&r.ID, &r.ProjectID, &r.StartedAt, &r.FinishedAt, &r.Status, &r.Error,
		&r.Ecosystems, &r.VulnCount, &r.CriticalCount, &r.HighCount, &r.ModerateCount, &r.LowCount); err != nil {
		return nil, err
	}
	return &r, nil
}

// ---- Apply events (audit trail) ----

type ApplyEvent struct {
	ID        int64    `json:"id"`
	ProjectID int64    `json:"project_id"`
	VulnID    string   `json:"vuln_id"`
	Package   string   `json:"package"`
	Ecosystem string   `json:"ecosystem"`
	DryRun    bool     `json:"dry_run"`
	Success   bool     `json:"success"`
	Applied   []string `json:"applied"`
	Error     string   `json:"error,omitempty"`
	CreatedAt int64    `json:"created_at"`
}

func (d *DB) RecordApply(projectID int64, res core.ApplyResult, dryRun bool) error {
	appliedJSON, _ := json.Marshal(res.Applied)
	_, err := d.conn.Exec(
		`INSERT INTO apply_events (project_id, vuln_id, package, ecosystem, dry_run, success, applied, error, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		projectID, res.VulnID, res.Package, string(res.Ecosystem),
		boolInt(dryRun), boolInt(res.Success), string(appliedJSON), res.Error, time.Now().Unix(),
	)
	return err
}

// ---- Dependency intelligence cache ----

const intelTTLSecs = 7 * 24 * 60 * 60 // 7 days

// GetDepIntel returns the cached intelligence JSON blob for (ecosystem, package).
// Returns ("", false, nil) when the entry is absent or older than 7 days.
func (d *DB) GetDepIntel(ecosystem, pkg string) (string, bool, error) {
	var blob string
	var createdAt int64
	err := d.conn.QueryRow(
		`SELECT blob, created_at FROM dep_intelligence WHERE ecosystem = ? AND package = ?`,
		ecosystem, pkg).Scan(&blob, &createdAt)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if time.Now().Unix()-createdAt > intelTTLSecs {
		return "", false, nil // stale — caller will re-fetch
	}
	return blob, true, nil
}

// SaveDepIntel upserts the intelligence JSON blob for (ecosystem, package).
func (d *DB) SaveDepIntel(ecosystem, pkg, blob string) error {
	_, err := d.conn.Exec(
		`INSERT INTO dep_intelligence (ecosystem, package, blob, created_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(ecosystem, package) DO UPDATE
		 SET blob = excluded.blob, created_at = excluded.created_at`,
		ecosystem, pkg, blob, time.Now().Unix())
	return err
}

// ---- helpers ----

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func joinComma(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}
