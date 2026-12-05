# `pqtrace` v0.2.0 Launch & Release Checklist

Follow these steps in order when ready to tag a release, push to GitHub, publish packages, and deploy the public leaderboard site.

---

## 1. Repository Configuration & Git Remote

If you forked `pqtrace` or want to re-target repository URLs, container registry paths, and contact email addresses to a different GitHub handle/email, run from the repository root:

```powershell
.\scripts\configure-repo.ps1 -Handle <your-github-handle> -ContactEmail <you@domain.com>
git add .
git commit -m "chore: configure repository metadata"
git push -u origin main
```

> `scripts/configure-repo.ps1` updates the GitHub handle and contact email across `Cargo.toml`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `dist-workspace.toml`, `action/action.yml`, `sdks/ts-jwt-bridge/package.json`, `sdks/ts-jwt-bridge/README.md`, `sdks/py-pqtrace-jwt/pyproject.toml`, `sdks/py-pqtrace-jwt/README.md`, `site/index.html`, `charts/pqtrace-agent/Chart.yaml`, `charts/pqtrace-agent/values.yaml`, `.github/workflows/release.yml`, `RELEASE_CHECKLIST.md`, and `LAUNCH.md` in one step.

---

## 2. Trigger Automated Cross-Platform Binary Release (`cargo-dist`)

```bash
git tag v0.2.0
git push origin v0.2.0
```
This triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) to build Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`) archives, `SHA256SUMS.txt`, `pqtrace-installer.sh`, and `pqtrace-installer.ps1`, and [`.github/workflows/containers.yml`](.github/workflows/containers.yml) to publish multi-arch (`linux/amd64`, `linux/arm64`) images to `ghcr.io/notnotdurgesh/pqtrace-agent` and `ghcr.io/notnotdurgesh/pqtrace-server`.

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

### Option B: GitHub Pages (Automated via `.github/workflows/pages.yml`)
In **Settings → Pages → Build and deployment**, set **Source** to **GitHub Actions** (the [`.github/workflows/pages.yml`](.github/workflows/pages.yml) workflow deploys `./site` directly to `https://notnotdurgesh.github.io/pqtrace/`). `site/index.html` loads `site/data.js` (`window.__LEADERBOARD_DATA__`) and `site/leaderboard.json` with zero external CDN dependencies.

---

## 6. Post-Launch Verification

- Verify `curl -LsSf https://github.com/notnotdurgesh/pqtrace/releases/latest/download/pqtrace-installer.sh | sh`
- Verify `irm https://github.com/notnotdurgesh/pqtrace/releases/latest/download/pqtrace-installer.ps1 | iex`
- Verify `docker pull ghcr.io/notnotdurgesh/pqtrace-agent:0.2.0` and `docker pull ghcr.io/notnotdurgesh/pqtrace-server:0.2.0`
- Verify `helm lint ./charts/pqtrace-agent` on a Linux CI runner or workstation with Helm installed.
