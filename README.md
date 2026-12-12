# grass

Modular software environment for automating Linux system security tasks.

## MVP scope

- Out-of-process security audit modules
- JSON stdin/stdout contract + manifest validation
- Desktop + server profiles (Ubuntu LTS baseline)
- Text + JSON reports, audit log
- Audit-only mode (no automatic remediation in MVP)

## Workspace

- `crates/grass-cli` — CLI entrypoint
- `crates/grass-core` — registry, runner, reporting, profiles
- `crates/grass-module-api` — contract types and schemas/helpers
- `modules/` — security modules
- `profiles/` — desktop/server baseline profiles

## Quick start

```bash
cargo run -p grass-cli -- modules list
cargo run -p grass-cli -- scan --profile profiles/desktop-baseline.toml --format text
```

## Web UI

Start the web server (binds to `127.0.0.1:8080` by default):

```bash
cargo run -p grass-web -- \
  --bind 127.0.0.1:8080 \
  --modules-dir modules \
  --profiles-dir profiles \
  --reports-dir reports \
  --static-dir crates/grass-web/static
```

Then open `http://127.0.0.1:8080/` in your browser.

### Web UI features
- **Dashboard** — scan summary, module results, remediation panel
- **Findings** — searchable/filterable list of audit findings with `fixable` badges
- **Modules** — discovered module contracts and privileges
- **Audit log** — module execution and remediation action history
- **Scan diff** — compare two scan reports (before/after remediation)
- **Remediation (Plan / Fix)** — build a fix plan, run dry-run, apply selected actions, verify with post-fix diff

### Remediation safety
- Dry-run is the default — nothing is applied unless you explicitly confirm
- Apply requires a confirmation dialog showing the exact commands that will run
- Before applying, files declared in `backup_files` are copied to `.grass-bak-<ts>`
- On apply failure, the rollback command is executed automatically
- All fix actions are logged to `audit.log.jsonl`

### CLI remediation
```bash
cargo run -p grass-cli -- plan --report reports/latest-report.json
cargo run -p grass-cli -- fix --report reports/latest-report.json          # dry-run
cargo run -p grass-cli -- fix --report reports/latest-report.json --apply --yes  # apply
cargo run -p grass-cli -- fix --report reports/latest-report.json --apply --yes --verify --profile profiles/desktop-baseline.toml
```

## Documentation

Diploma/MVP planning docs are maintained at:

`/home/jupy/obsidian/here/all_docs/diploma_docs/docs/`
