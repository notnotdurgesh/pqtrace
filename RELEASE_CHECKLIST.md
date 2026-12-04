# `pqtrace` v0.1.0 Launch & Release Checklist

Follow these steps in order when ready to rename the local directory, push to GitHub, publish packages, and deploy the public leaderboard site.

---

## 1. Rename Local Folder & Initialize Git Remote

Close any open editors/terminals holding handles inside `pytrace`, then run in PowerShell from `C:\Users\durge\Downloads`:

```powershell
Rename-Item -Path .\pytrace -NewName pqtrace
Set-Location .\pqtrace
.\scripts\configure-repo.ps1 -Handle <your-github-handle> -ContactEmail <you@domain.com>
git init -b main
git add .
git commit -m "feat: initial pqtrace v0.1.0 runtime PQC observability engine, SDKs, Helm chart, and leaderboard"
git remote add origin https://github.com/notnotdurgesh/pqtrace.git
git push -u origin main
```

> `scripts/configure-repo.ps1` updates `notnotdurgesh/pqtrace` and `durgesh.coco@gmail.com` across `Cargo.toml`, `README.md`, `dist-workspace.toml`, `action/action.yml`, `sdks/ts-jwt-bridge/package.json`, `sdks/py-pqtrace-jwt/pyproject.toml`, `site/index.html`, `charts/pqtrace-agent/Chart.yaml`, `charts/pqtrace-agent/values.yaml`, `.github/workflows/release.yml`, `RELEASE_CHECKLIST.md`, and `LAUNCH.md` in one step before your initial commit.

---

## 2. Trigger Automated Cross-Platform Binary Release (`cargo-dist`)

```bash
git tag v0.1.0
git push origin v0.1.0
```
This triggers [`.github/workflows/release.yml`](file:///c:/Users/durge/Downloads/pytrace/.github/workflows/release.yml) to build Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`) archives, `SHA256SUMS.txt`, `pqtrace-installer.sh`, and `pqtrace-installer.ps1`.

---

## 3. Publish Rust Crates to `crates.io` (Dependency Order)

```bash
cargo login
cargo publish -p pqtrace-ebpf-common
cargo publish -p pqtrace-core
cargo publish -p pqtrace-probe
cargo publish -p pqtrace-cbom
cargo publish -p pqtrace-server
cargo publish -p pqtrace-cli
```

---

## 4. Publish TypeScript & Python RFC 9964 SDKs

### npm (`@pqtrace/jwt-bridge`)
```bash
cd sdks/ts-jwt-bridge
npm login
npm run build && npm test
npm publish --access public
```

### PyPI (`pqtrace-jwt`)
```bash
cd sdks/py-pqtrace-jwt
python -m pytest
python -m build
twine upload dist/*
```

---

## 5. Deploy Public Leaderboard Microsite (`site/`)

### Option A: Cloudflare Pages
```bash
npx wrangler pages deploy ./site --project-name pqtrace-watch
```

### Option B: GitHub Pages
Enable GitHub Pages on `main` -> `/site` (or copy `site/` to `gh-pages` branch). `site/index.html` loads `site/data.js` (`window.__LEADERBOARD_DATA__`) and `site/leaderboard.json` with zero external CDN dependencies.

---

## 6. Post-Launch Verification

- Verify `curl -LsSf https://github.com/notnotdurgesh/pqtrace/releases/latest/download/pqtrace-installer.sh | sh`
- Verify `irm https://github.com/notnotdurgesh/pqtrace/releases/latest/download/pqtrace-installer.ps1 | iex`
- Verify `helm lint ./charts/pqtrace-agent` on a Linux CI runner or workstation with Helm installed.
