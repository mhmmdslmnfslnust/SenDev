# Demo scenarios

Each folder in `fixtures/` contains canned scanner output (the same JSON
shapes gitleaks/Semgrep/pip-audit/Trivy actually produce) so the engine
and dashboard can be rehearsed offline, with no Docker, Semgrep install,
or internet connection required.

| Scenario | What it simulates | Expected decision |
|---|---|---|
| `clean` | No findings from any scanner | `ACCEPT_CLEAN` |
| `secret-leak` | A hardcoded AWS key committed to `app/config.py` | `BLOCK` (secrets always block) |
| `fixable-dependency` | One dependency CVE with a known patched version, nothing else | `AUTO_REMEDIATE` |
| `sql-injection-and-vuln-deps` | A SAST SQL-injection finding + two vulnerable dependencies | `BLOCK` (score over threshold) |

Run one:

```
python demo/simulate_run.py secret-leak
python demo/simulate_run.py fixable-dependency --dashboard
```

`--dashboard` regenerates a local copy of the dashboard under
`demo/local-dashboard-data/site/` (gitignored - it's scratch output for
rehearsal, not part of the real run history). Serve it with:

```
python -m http.server --directory demo/local-dashboard-data/site 8000
```

## For the live presentation

For the actual demo in front of the class, don't use the fixtures - push
real commits to a real GitHub repo and let the real pipeline run:

1. A clean commit -> watch it sail through to `deploy`.
2. A commit that edits `app/legacy_search.py` to reintroduce the SQL
   concatenation bug more obviously, or pins back an old dependency ->
   watch Semgrep/pip-audit catch it and the engine `BLOCK` the build (red
   X on the commit).
3. A commit that lowers a dependency pin to an old-but-patchable version
   -> watch `AUTO_REMEDIATE` open a real pull request.
4. A commit with an obviously fake secret pattern (never a real one!) ->
   watch gitleaks catch it and the engine `BLOCK` immediately.

Then open the published dashboard (GitHub Pages URL) and show the same
four runs there, with the "why" rationale for each.
