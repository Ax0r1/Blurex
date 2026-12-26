# Blurex — GitHub Release Checklist

Status: prepared locally, NOT published. Publication waits for the owner's
explicit go-ahead.

## Done

- [x] README bilingual (Arabic/English): overview, architecture, install,
      BYOK key/endpoint setup, geofence, blue team, lab test results with
      numbers, honest limits
- [x] LICENSE (MIT)
- [x] .gitignore (secrets, env files, operator data, caches)
- [x] Secret scan: no real keys in the tree (only fake test fixtures)
- [x] Local artefacts removed (__pycache__)
- [x] CI workflow (.github/workflows/ci.yml): tests on Python 3.11/3.12
      plus a secret-scan job
- [x] SECURITY.md and CONTRIBUTING.md (defensive-only rule)
- [x] Full test suite green: 123 tests

## Remaining (needs the owner)

- [ ] Owner creates the GitHub repository (e.g. Ax0r1/Blurex) — the
      assistant's GitHub app cannot create repositories
- [ ] Owner adds the CI workflow file in the GitHub UI if the assistant's
      app lacks Workflows permission, or grants that permission
- [ ] First push of this tree to main
- [ ] Repo description and topics (cybersecurity, blue-team, waf,
      multi-agent, defensive-security)
- [ ] Optional: enable GitHub Pages from docs/ for the SOC console
- [ ] Optional: tag v1.0.0 release
