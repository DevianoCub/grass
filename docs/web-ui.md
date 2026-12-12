# grass Web UI — User Guide

## Overview

`grass-web` is an axum-based HTTP server that serves:
- A **REST API** under `/api/*` (scan, plan, fix, diff, audit log, modules, profiles)
- A **static dark-theme frontend** (HTML/CSS/JS) served from `--static-dir`

The UI is designed for:
1. **Users** — non-technical operators who need to scan, review findings, and apply safe remediations
2. **Presentations/demos** — clear before/after evidence of remediation

## Starting the server

```bash
cargo run -p grass-web -- \
  --bind 127.0.0.1:8080 \
  --modules-dir modules \
  --profiles-dir profiles \
  --reports-dir reports \
  --static-dir crates/grass-web/static
```

| Flag | Default | Description |
|------|---------|-------------|
| `--bind` | `127.0.0.1:8080` | Listen address (localhost only by default) |
| `--modules-dir` | `modules` | Directory with security module executables |
| `--profiles-dir` | `profiles` | Directory with profile TOML files |
| `--reports-dir` | `reports` | Directory for scan reports and audit log |
| `--static-dir` | `crates/grass-web/static` | Frontend static files |
| `--token` | (none) | Optional Bearer token for `/api/*` endpoints |

Open `http://127.0.0.1:8080/` in your browser.

## Views

### Dashboard
The landing page shows:
- **Summary cards** — total modules, OK/warning/error/skipped counts, findings total
- **Module results** — table of each module's status, duration, findings, errors
- **Scan diff** — select two scans from history and compare
- **Module errors / incomplete notes** — detailed error messages per module
- **Remediation (Plan / Fix)** — remediation workflow panel

### Findings
Searchable table of all audit findings across all modules:
- Filter by search text (id, title, evidence, recommendation)
- Filter by severity (critical/high/medium/low/info)
- Findings with `remediation.supported=true` show a `fixable` badge
- Click a row to inspect the full finding JSON
- Use **"Use in Fix filter"** to pre-fill the remediation filter with `module:FINDING`

### Modules
Lists all discovered modules with:
- ID, name, version, type (audit)
- Privilege mode (unprivileged/privileged)
- Entrypoint path

### Audit log
Chronological list of all audit events:
- Module scan results (status, duration, findings, errors)
- Fix actions (status, exit code, backup files, rollback executed)
- Each event includes a timestamp

### Scan diff
Select an "old" and "new" scan from history and click **Compare** to see:
- New findings, resolved findings, changed findings
- Summary counts (new/resolved/changed/unchanged)

## Remediation workflow

The Remediation panel on the Dashboard supports the full safe remediation cycle:

### 1. Plan
Click **Plan** to build a remediation plan from the selected scan. The plan shows:
- Total findings and actionable findings
- For each actionable finding: severity, module, ID, title, apply command, requires root, risk

### 2. Preview actions
The plan preview table lists every actionable remediation with a checkbox:
- Select individual actions or use **Select all**
- The selection drives the `only` filter for dry-run/apply

### 3. Dry-run
Click **Dry-run selected** to execute the preview commands in dry-run mode:
- No changes are made to the system
- Each action shows exit code and output
- Results table shows `dry-run-ok` status per action

### 4. Apply
Click **Apply selected** (red button) to apply changes:
- A confirmation dialog shows the exact commands that will run
- Confirm to proceed
- Before applying, files declared in `backup_files` are copied to `.grass-bak-<timestamp>`
- On failure, the rollback command is executed automatically
- Results table shows per-action status (`applied`/`failed`/`skipped`), exit code, backups, rollback

### 5. Verify
Check **Verify after** before applying to automatically run a post-fix scan and show a diff:
- Resolved findings are highlighted
- New findings (if any) are highlighted
- The latest report is updated to the post-fix scan

## Diploma artifacts

Screenshots and reports for the diploma appendix are in `reports/`:

| File | Description |
|------|-------------|
| `reports/screenshots/01-dashboard.png` | Web UI dashboard (dark theme, remediation panel) |
| `reports/grass-scan-latest.html` | HTML scan report export |
| `reports/latest-scan.json` | JSON scan report |
| `reports/arch-server/sysctl-hardening.diff.txt` | Before/after diff (3 sysctl findings resolved) |
| `reports/arch-server/sysctl-hardening.before-report.json` | Pre-fix scan (Arch server) |
| `reports/arch-server/sysctl-hardening.after-report.json` | Post-fix scan (Arch server) |

## Safety guarantees

1. **Dry-run by default** — no changes without explicit `--apply` / `--yes`
2. **Confirmation dialog** — UI shows exact commands before applying
3. **Backup before apply** — declared files are backed up to `.grass-bak-<ts>`
4. **Automatic rollback** — on apply failure, rollback command runs automatically
5. **Command-only apply** — by default only `kind: "command"` remediations can be applied; others require `--allow-unsafe`
6. **Root guard** — actions requiring root fail gracefully if not running as root (unless `--allow-unsafe`)
7. **Audit logging** — every fix action is logged to `audit.log.jsonl` with command, exit code, stdout, stderr, backups, rollback

## API endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/health` | GET | Server health |
| `/api/modules` | GET | Discovered modules |
| `/api/profiles` | GET | Available profiles |
| `/api/scans` | GET/POST | List scans / run a new scan |
| `/api/scans/latest` | GET | Latest scan report |
| `/api/scans/latest/html` | GET | Latest scan as HTML |
| `/api/scans/:id` | GET | Specific scan report |
| `/api/scans/:id/html` | GET | Specific scan as HTML |
| `/api/scans/status` | GET | Scan execution status |
| `/api/diff` | GET | Diff two scans (`?old=...&new=...`) |
| `/api/plan` | GET | Build fix plan (`?id=...&only_supported=...`) |
| `/api/fix` | POST | Run fix actions (JSON body) |
| `/api/audit-log` | GET | Audit log events (`?limit=...`) |

## Reports directory

After running scans, `reports/` contains:
- `scan-<timestamp>.json` — individual scan reports
- `latest-report.json` — most recent scan
- `audit.log.jsonl` — audit log (module results + fix actions)
- `grass-scan-latest.html` — HTML export of latest scan (manual via API)

## CLI equivalent

All web UI actions have CLI equivalents:

```bash
# Plan
cargo run -p grass-cli -- plan --report reports/latest-report.json

# Dry-run
cargo run -p grass-cli -- fix --report reports/latest-report.json

# Apply (requires confirmation)
cargo run -p grass-cli -- fix --report reports/latest-report.json --apply --yes

# Apply + verify with post-fix diff
cargo run -p grass-cli -- fix --report reports/latest-report.json \
  --apply --yes --verify --profile profiles/desktop-baseline.toml

# Diff two scans
cargo run -p grass-cli -- diff --old before.json --new after.json
```
