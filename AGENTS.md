# Repository Engineering & Workflow Rules (`node-pades`)

These rules apply to every AI assistant (GitHub Copilot, Claude Code, etc.) working on this repository.

## 1. Architecture & Code Quality
- **Zero runtime dependencies**: use only Node.js `>= 20` built-ins (`node:crypto`, `node:zlib`, native `fetch`, etc.).
- **SOLID, Design Patterns & Clean Code**: every new feature, fix, or refactor must follow SOLID principles, clean modular design, and avoid code duplication.
- **TypeScript strictness**: keep `npm run typecheck` (`tsc --noEmit`), `npm test` (`vitest run`), and `npm run build` (`tsup` dual ESM + CJS + DTS) passing with zero errors.
- **Formatting**: 4 spaces indentation, LF line endings, UTF-8 (`.editorconfig`).
- **Standards compliance**: adhere strictly to ETSI EN 319 142-1/2, EN 319 102-1, TS 119 102-2, TS 119 312, TS 119 612, EN 319 412-5, ISO 32000-1/2, ISO 19005 (PDF/A), and RFC 5652/5035/3161/5280/6960/8954/8419. Always fail closed on cryptographic, trust, or structural errors.

## 2. Mandatory Development Workflow (Features & Fixes)
1. **Dedicated branch**: always create a dedicated branch (`feat/...`, `fix/...`, `chore/...`) from `main`. Never implement directly on `main`.
2. **Implement + Test**: write focused tests covering happy paths, edge cases, and negative/security cases in `tests/`. Run `npm run typecheck && npm test && npm run build`.
3. **Pre-merge Multi-Agent Review (mandatory before merging into `main`)**:
   - Launch specialized review subagents in parallel:
     - **Security review**: `gpt-6.3-astra` (or best available security reviewer) — vulnerabilities, fail-open paths, ASN.1/PDF tampering, SSRF, secret leakage.
     - **Domain / PAdES & SOLID review**: `claude-opus-5.5` — ETSI/ISO/RFC conformance, design patterns, SOLID, clean code.
     - **Tests & Edge-Cases review**: `claude-opus-5.5` — regressions, flaky tests, missing negative cases.
   - Fix all confirmed findings before merging.
4. **Commit & Merge**:
   - **Never include `Co-authored-by:` trailers** in commit messages.
   - Merge into `main` (`git merge --no-ff`) only when checks and pre-merge reviews are green, then delete the feature branch.
5. **Post-merge Multi-Agent Review (mandatory after merging into `main`)**:
   - Re-run the specialized review agents against `git diff HEAD~1..HEAD` on `main` to catch any residual regressions, bugs, or non-conformities.
6. **Release**:
   - Update `README.md` when public API or capabilities change.
   - Bump version in `package.json`, sync `package-lock.json`, commit, push `main`, and create a GitHub Release (`vX.Y.Z`) to trigger automatic npm publishing with Trusted Publisher & provenance (`.github/workflows/publish.yml`).
