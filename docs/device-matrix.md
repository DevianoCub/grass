# Device Verification Matrix (grass)

Read-only checks only. No remediation/auto-fix actions were applied.

| Host | OS / Role | Access | Date | Profile | Result | Artifacts / Evidence | Notes |
|---|---|---|---|---|---|---|---|
| local (this machine) | NixOS / desktop | local | 2026-12-06 | `desktop-baseline` | total=8 ok=1 warning=6 error=0 skipped=1 incomplete=2; findings=18 (high=4, medium=14) | `grass/reports/nixos/scan-desktop.json`, `grass/reports/nixos/scan-desktop.html` | `updates-audit` skipped on NixOS (declarative). `user-auth` incomplete without `/etc/shadow` permission. `services-audit` OK after allowlist (tcp 2204). |
| magi (`192.168.1.15:2204`, persius) | Arch Linux / desktop | SSH (key auth) | 2026-12-06 (partial, module smoke) | module-level inputs (desktop) | `services-audit` OK (grouped public listener tcp/2204 allowed); `sysctl-hardening` warning (checked=11 failed=6); `ssh-private-keys-audit` warning (checked_keys=4, real user-key findings) | session-verified command outputs (temp dir `/tmp/grass-test.*`, cleaned) | Full `grass-cli` scan not executed on Arch because NixOS-built binary cannot run on Arch (Nix dynamic linker). Python modules verified read-only via temp copy + cleanup. |
| magi (earlier) | Arch Linux / desktop | SSH (key auth) | 2026-12-03 | desktop profile/manual module runs | After fixes: `ssh-audit` OK (no false desktop PasswordAuthentication finding), `fs-permissions` OK (no /etc symlink false positives), `firewall-audit` FW-003 incomplete when `nft` status not permitted | previous session logs / commits `fe3b2a2` | Demonstrated false-positive fixes and incomplete-check handling. |

## Gaps / Next Verification
- Re-run full Arch scan using an Arch-native/static build (or run via nix on Arch) and save `reports/arch/scan-desktop.json|html`.
- Add Void/iOS tunnel targets when SSH access is available.
- Capture UI screenshots (dashboard, findings, diff, HTML export) for diploma appendix.
