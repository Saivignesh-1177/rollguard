# Walkthrough

A guided tour for someone reading the code for the first time, plus interview
questions and exercises. Read the modules in the order below; each one only
depends on the ones before it.

## File tour

| file | what to look at |
|---|---|
| `rollguard/versions.py` | Four comparators (PEP 440, SemVer, dpkg, apk) behind one `compare(ecosystem, a, b)`. `bump_kind` treats a 0.x minor bump as major, as SemVer says. `pep440_satisfies` and `npm_satisfies` evaluate constraints. They never raise on odd input. |
| `rollguard/net.py` | `Fetcher`: every network call goes through it. Responses are cached by a hash of method, URL and body. `offline=True` turns a cache miss into `OfflineMiss` instead of a request. `shape=` trims big responses before caching. 429 and 5xx are retried with backoff. The test fixtures are just a recorded cache directory. |
| `rollguard/sbom.py` | `Component` and the parsers. Note that parsers keep the file and line of each declaration: the planner edits that exact line later. `to_cyclonedx` writes the SBOM. |
| `rollguard/dockerimg.py` | Runs a base image once with `--network none` and reads `/etc/os-release` plus the apk or dpkg database. Memoized in the cache so tests replay it. |
| `rollguard/osv.py` | `OSVSource.advisories` asks OSV for *all* advisories per package (no version in the query) because the planner needs the history. `_in_range` implements the OSV range algorithm (introduced, fixed, last_affected). `group_advisories` merges GHSA, PYSEC and CVE twins so one flaw is one finding. |
| `rollguard/intel.py` | CVSS 3.x base score from the vector (spec section 7.1, including the round-up function), KEV and EPSS fetchers. |
| `rollguard/reach.py` | AST import scan for Python, regex `require`/`import` scan for JS, test files excluded. `assess` walks up the dependency graph to call a package "indirect" when an imported package depends on it. |
| `rollguard/registry.py` | PyPI, npm and Docker Hub metadata, PyPI `requires_dist` graph, endoflife.date lookup. |
| `rollguard/prioritize.py` | The score and its explanation. Read the module docstring first; the weights are there. |
| `rollguard/scan.py` | Glue: inventory, images, OSV, reachability, intel, findings. |
| `rollguard/plan.py` | `choose_target` (lowest clean version, then same-major fallback), `couple_risky` (merge majors that need each other), `choose_image_tag` (same line, same variant), `build_override_group` (npm second pass), text edits and diffs. |
| `rollguard/verify.py` | Install, tests, Docker smoke check, behaviour diff. `scrub` keeps local paths out of evidence. |
| `rollguard/apply.py` | `Workspace` (git worktree or copy), `_try` (snapshot, write, verify, commit or restore and reinstall), `run_apply` (baseline first, then groups, fallbacks, follow-up pass, `--write`). |
| `rollguard/vex.py`, `rollguard/report.py` | OpenVEX statements and the Markdown/JSON evidence. |
| `examples/` | Three targets. The Flask app imports `flask.Markup` on purpose so the Flask 3 upgrade fails for a real reason. |
| `tests/` | `test_pipeline_offline.py` is the best place to see the whole thing work end to end without a network. |

## A run, step by step (flask-app)

1. `sbom.inventory` reads `requirements.txt`: five pins, each with its line number.
2. `OSVSource.advisories` sends one `querybatch` for the five names, then
   fetches each advisory record.
3. `osv.match` keeps the records whose ranges include the pinned version and
   merges twins: 33 findings.
4. `registry.pypi_parent_graph` learns that flask requires werkzeug and
   jinja2, so those are "indirect" because `app.py` imports flask. Nothing
   requires or imports pyjwt, but it is a runtime pin that an imported
   library could load, so it is "unknown" and not written off as unused.
5. `plan.choose_target` for werkzeug walks the candidate versions upward and
   stops at the first one no advisory covers (3.1.9). That is a major bump, so
   it also finds the best 2.x version (2.3.8 clears 3 of 10).
6. `couple_risky` reads flask 3.1.3's `requires_dist`, sees `werkzeug>=3.1.0`
   and merges the two majors into one group.
7. `apply.run_apply` creates the worktree, runs the baseline (install, tests,
   behaviour probe), then G1, G2 (fails on `ImportError: Markup`), restores,
   reinstalls, then G2b. Each kept group is one commit on the branch.
8. The `after` hook rescans the worktree; the report compares before and after.

## Design choices worth defending

- **Lowest clean version, not latest.** Smallest diff, smallest behaviour
  change, and it naturally prefers patch over minor over major.
- **Groups, not one big bump.** A failure rolls back only the group that
  failed, so one bad major does not cost you the safe patches.
- **Baseline first.** If the tests are red before any change, nothing that
  follows can be judged, so apply stops and says so.
- **Rescan is the truth.** "Fixed" in the report and in VEX comes from a
  rescan of the changed workspace, not from what the plan predicted.
- **Offline is a mode, not a fallback.** `--offline` refuses to touch the
  network, which is what an air-gapped CI runner needs.

## Interview questions

1. Why does Rollguard query OSV without a version, when the API can filter by version for you?
2. Walk through `_in_range` for events `introduced 0, fixed 2.2.3, introduced 2.3.0, fixed 2.3.8` and version 2.3.1.
3. Why is a 0.18.0 to 0.19.0 upgrade treated as major?
4. The Flask 3 upgrade passed install and failed tests. What would have happened with Dependabot? With `osv-scanner fix`?
5. What is the difference between "not imported" and "not reachable"? When is a VEX `not_affected` claim from an import scan wrong?
6. EPSS 0.02 and CVSS 9.8, or EPSS 0.6 and CVSS 5.3: which do you fix first, and how does the Rollguard formula answer?
7. Why does a rescan show 0 findings for `alpine:3.14.10`, and why is that misleading?
8. What can go wrong when `apply` runs a project's tests, and how would you sandbox it?
9. Why are npm overrides marked risky even when they are patch bumps?
10. How would you make the behaviour diff useful for a service with timestamps and random ids in its responses?

## Exercises

1. **CVSS 4.0.** Implement the FIRST macro-vector scoring in `intel.py` and
   replace the label fallback. Test against vectors from the FIRST calculator.
2. **uv.lock / poetry.lock edits.** Teach `plan.render` to change a lockfile
   and verify with `poetry install` or `uv sync`.
3. **Go.** Plan `go get module@version` bumps, verify with `go test ./...`,
   and call `govulncheck -json` for symbol-level reachability.
4. **Behaviour probe normalisation.** Add a `behaviour_ignore` list of regexes
   applied to both outputs before diffing.
5. **PR mode.** After apply, push the branch and run `gh pr create --body-file report.md`.
6. **Policy gate.** Fail `scan --fail-on` only for findings that are both P1
   and reachable, and add a test.
