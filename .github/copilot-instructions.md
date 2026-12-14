# Copilot Instructions (`node-pades`)

Follow all engineering, code quality, and review workflow rules defined in [`AGENTS.md`](../AGENTS.md).

## Quick Checklist
- **Branching**: always work on a dedicated `feat/...`, `fix/...`, or `chore/...` branch; never commit feature/fix work directly to `main`.
- **Code Quality**: zero runtime dependencies (`node >= 20`), SOLID principles, design patterns, clean code, fail-closed security.
- **Validation**: run `npm run typecheck && npm test && npm run build`.
- **Pre-merge Review**: before merging into `main`, run parallel expert subagents:
  - Security review (`gpt-6.3-astra`)
  - PAdES / ETSI conformance & SOLID review (`claude-opus-5.5`)
  - Test & edge-case review (`claude-opus-5.5`)
- **Commits**: NEVER add `Co-authored-by:` trailers to commit messages.
- **Post-merge Review**: after merging into `main`, re-run the expert review subagents on `HEAD~1..HEAD` to verify zero regressions.
- **Release**: update `README.md`, bump `package.json` + `package-lock.json`, push `main`, and create a GitHub Release (`vX.Y.Z`) for Trusted Publisher npm release.
