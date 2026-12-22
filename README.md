# When the Shell Script Gets Caught and the Implant Doesn't

A self-test of default Windows 11 defenses against an in-memory-mapped trojan, including post-hoc confound analysis, verified Sysmon 15.31 telemetry configuration, and a controlled Hyper-V second-run protocol.

## Contents

- [`paper.md`](paper.md) — Full paper (Markdown, sanitized for public release).
- [`docs/index.html`](docs/index.html) — Static web edition for GitHub Pages (also print-ready for PDF export).
- [`lab/vm-test-plan.md`](lab/vm-test-plan.md) — Controlled Hyper-V second-run protocol.
- [`lab/sysmon-lab.xml`](lab/sysmon-lab.xml) — Verified Sysmon 15.31 configuration (`schemaversion="4.90"`).
- [`lab/install-sysmon.ps1`](lab/install-sysmon.ps1) — Elevated PowerShell helper that validates `sysmon-lab.xml` and installs/updates Sysmon (downloads Sysmon from Sysinternals if not present locally).
- [`lab/find-private-exec.ps1`](lab/find-private-exec.ps1) — Read-only memory scanner enumerating unbacked `MEM_PRIVATE` executable regions (`VirtualQueryEx` / `ReadProcessMemory` / `K32GetMappedFileNameW`).

## Safety Notice

This repository contains **defensive research documentation and telemetry tooling only**. No malware binaries, loader source code, encrypted payloads, or redistributed Sysinternals executables are included.

## Publishing to GitHub & GitHub Pages

1. Initialize and push this `publish/` directory as a new GitHub repository:

   ```powershell
   git init -b main
   git add .
   git commit -m "Initial publication of paper and defensive lab artifacts"
   gh repo create <repo-name> --public --source=. --remote=origin --push
   ```

2. Enable GitHub Pages in **Settings → Pages**:
   - **Source:** Deploy from a branch
   - **Branch:** `main`
   - **Folder:** `/docs`

## License

- Defensive scripts and configurations (`lab/`): [MIT License](LICENSE).
- Paper text (`paper.md`, `docs/index.html`): CC BY 4.0 recommended (update as preferred).
