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

## Documentation

Diploma/MVP planning docs are maintained at:

`/home/jupy/obsidian/here/all_docs/diploma_docs/docs/`
