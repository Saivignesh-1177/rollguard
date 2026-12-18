<p align="center">
  <img src="docs/header.png" width="100%" alt="rollguard: Upgrades vulnerable dependencies with the smallest safe change and rolls back when tests fail. 60 / 82 findings fixed, 3 demo apps; 1 / 7 groups rolled back; 0 exploit code">
</p>

Formerly SUTURE. Rollguard is unrelated to SUTURE, the 2021 academic research tool from seclab-ucr.

**Upgrades vulnerable dependencies with the smallest change that clears the advisories, runs your tests, and rolls the change back on its own when it breaks something.** Across three demo apps it fixed 72 of 82 findings and rolled back 1 of 8 upgrade groups when the tests failed.

[![CI](https://github.com/Saivignesh-1177/rollguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/rollguard/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/Saivignesh-1177/rollguard)](https://github.com/Saivignesh-1177/rollguard/releases) [![license](https://img.shields.io/github/license/Saivignesh-1177/rollguard)](LICENSE)

<img src="docs/demo.svg" width="100%" alt="Terminal recording of a real run: rollguard scans examples/flask-app (33 findings), applies G1, rolls back the Flask 3 major upgrade when the tests fail with ImportError, keeps the same-major fallback G2b, and rescans.">

The recording above is a real run on the bundled Flask demo, made on
2026-12-07. Since then the leftover pyjwt pin is upgraded as a third group
(see Results); the full text of the run of 2026-12-17 is
in [docs/demo.txt](docs/demo.txt) and the report it wrote, including the
failing test output for the rolled-back group, is
[docs/demo/flask-app/report.md](docs/demo/flask-app/report.md).

> **Defensive only.** Rollguard contains no exploit code and never attempts
> exploitation. "Reachable" in its output means a static import path exists.

## Try it in five minutes

One line to install (Python 3.10+, no runtime dependencies):

```bash
pipx install git+https://github.com/Saivignesh-1177/rollguard
# or run it without installing: uvx --from git+https://github.com/Saivignesh-1177/rollguard rollguard --help
# or in any venv:                pip install git+https://github.com/Saivignesh-1177/rollguard
```

Then, from your project's root:

```bash
rollguard quickstart
```

`quickstart` is read-only: it reads your manifests, matches them against
OSV, prints the findings and the grouped upgrade plan as diffs, and changes
nothing. Package names go to OSV and PyPI or npm, advisory ids to FIRST EPSS,
and the CISA KEV list is downloaded; nothing else leaves the machine. Add
`--offline --cache DIR` to make no network calls at all.

This is a real run on the bundled Flask demo from a wheel installed into a
fresh venv (offline, from the recorded advisory data in
`tests/fixtures/cache`; the path in the first line is shortened and the second
and third diffs are cut):

```text
$ cd examples/flask-app && rollguard quickstart --offline --cache ../../tests/fixtures/cache
rollguard 0.2.0 quickstart: read-only scan and plan of .../rollguard/examples/flask-app
Nothing is installed, executed or changed. Offline: only the local cache is read.

manifests read:
  requirements.txt: 5 entries, 5 pinned

findings (top 10 of 33, highest score first):
  P2  57  CVE-2023-30861         flask 2.2.2  [imported]
  P2  56  CVE-2024-56201         jinja2 3.1.2  [indirect]
  P2  56  CVE-2024-34069         werkzeug 2.2.2  [indirect]
  P2  55  CVE-2023-32681         requests 2.25.1  [imported]
  ...
5 components, 33 findings, 0.13s

G1 [low] patch/minor bumps in requirements.txt
   jinja2 3.1.2 -> 3.1.6 (patch); clears 5, leaves 0
   requests 2.25.1 -> 2.33.0 (minor); clears 4, leaves 0
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,7 +1,7 @@
 # Pinned on purpose: these are old releases with published advisories.
 flask==2.2.2
 werkzeug==2.2.2
-jinja2==3.1.2
-requests==2.25.1
+jinja2==3.1.6
+requests==2.33.0
 # left over from an auth experiment, nothing imports it any more
 pyjwt==1.7.1

G2 [risky] major upgrade flask 2.2.2 -> 3.1.3 + werkzeug 2.2.2 -> 3.1.9 (coupled: flask 3.1.3 requires werkzeug>=3.1.0)
   flask 2.2.2 -> 3.1.3 (major); clears 2, leaves 0
   werkzeug 2.2.2 -> 3.1.9 (major); clears 10, leaves 0
   fallback if it fails: flask 2.2.2 -> 2.2.5 (patch); clears 1, leaves 1
   fallback if it fails: werkzeug 2.2.2 -> 2.3.8 (minor); clears 3, leaves 7
   ...

G3 [risky] major upgrade pyjwt 1.7.1 -> 2.15.0
   pyjwt 1.7.1 -> 2.15.0 (major); clears 12, leaves 0
   ...

next steps:
  rollguard scan . --explain    every finding with the reasoning behind its score
  rollguard report .            report.md, evidence.json, OpenVEX and SBOM; still changes nothing
  rollguard apply .             apply each group in a separate workspace, run your tests, roll back
                              failures; your tree is untouched unless you add --write
apply installs dependencies and runs the project's tests, so use it on code you trust.
```

The next step, from the same install, runs the whole loop on the demo:
`rollguard apply examples/flask-app --offline --cache tests/fixtures/cache --no-syft --no-docker --no-git --out-dir out`.
[docs/demo.txt](docs/demo.txt) records the same run from a clone in git mode
(2026-12-17, my laptop). It ended like this, commit hashes left out:

```text
  G1 kept
  G2 major upgrade flask 2.2.2 -> 3.1.3 + werkzeug 2.2.2 -> 3.1.9 (coupled: flask 3.1.3 requires werkzeug>=3.1.0): applied, verifying
  G2 rolled back: tests failed: exit 1: python -m unittest discover -s tests; reinstalling previous state
  trying fallback G2b
  G2b fallback flask 2.2.2 -> 2.2.5 + werkzeug 2.2.2 -> 2.3.8: applied, verifying
  G2b kept
  G3 major upgrade pyjwt 1.7.1 -> 2.15.0: applied, verifying
  G3 kept
rescanning the remediated workspace
found 33, groups kept 3, applied unverified 0, rolled back 1, fixed 25, remaining 8, scan 0.21s, apply 299.55s
```

Rollguard is not on PyPI yet. Use the git URL above.

## Quickstart from a clone (no network, no install)

Stdlib only, Python 3.10+. These replay recorded OSV, EPSS, KEV and registry
responses from `tests/fixtures/cache`, so they work offline from a fresh clone:

```bash
git clone https://github.com/Saivignesh-1177/rollguard && cd rollguard
python -m rollguard scan examples/flask-app --offline --cache tests/fixtures/cache --no-syft --explain
python -m rollguard plan examples/flask-app --offline --cache tests/fixtures/cache --no-syft
```

The first prints 33 findings with a sentence per score component, the second
the grouped upgrade plan as unified diffs. Neither changes anything.

The full loop, which installs packages with pip into a throwaway worktree and
runs the demo's tests (needs network for pip, 3 to 5 minutes on my laptop):

```bash
python -m rollguard apply examples/flask-app --offline --cache tests/fixtures/cache --no-syft --out-dir out
```

On your own project, online:

```bash
python -m rollguard scan path/to/project --explain       # findings with the reasoning
python -m rollguard apply path/to/project --out-dir out  # worktree, verify, roll back, report
```

## What it does (phase 1)

| step | how |
|---|---|
| **scan** | SBOM from `requirements*.txt`, `poetry.lock`, `uv.lock`, `pyproject.toml` (`[project]` dependencies, `[project.optional-dependencies]`, `[dependency-groups]` and `[tool.uv] dev-dependencies`, when there is no `poetry.lock` or `uv.lock`), `package-lock.json` (v1 to v3), `package.json`, `go.mod`, Dockerfile `FROM` lines; `syft` output merged in when installed. Base images are run once with `docker run --network none` to read the apk or dpkg database. Matched against OSV, online (`api.osv.dev`, cached) or fully offline from OSV's `<ECOSYSTEM>/all.zip` exports. Exports a CycloneDX 1.5 SBOM. |
| **prioritize** | 0 to 100 score: CVSS 3.x base score computed from the vector (up to 40), CISA KEV membership or FIRST EPSS probability (up to 35), import-level reachability for Python and JavaScript (up to 15), internet exposure from `rollguard.json` (10). No import path halves the total. Every score comes with a sentence per component. |
| **VEX** | OpenVEX v0.2.0: `not_affected` with `vulnerable_code_not_in_execute_path` when nothing imports the package, `fixed` when a rescan confirms the fix, `affected` with an action statement otherwise. |
| **plan** | For each package, the lowest version that no OSV record marks as affected, filtered by declared constraints and by the `requires_dist` of the other pinned packages. Patch and minor bumps in one manifest form one low-risk group. Each major upgrade is its own risky group with a same-major fallback. Majors that only work together (Flask 3.1 needs Werkzeug 3.1) are coupled into one group. Base images move to the newest tag in the same version line and variant. Everything is shown as a unified diff first. |
| **apply** | A `git worktree` on a new `rollguard/remediate-<time>` branch (or a temp copy if the tree is dirty or not a repo). One group at a time: install, run the project's tests, build and smoke test the container on an HTTP health path when there is a Dockerfile, diff a behaviour probe before and after. Fail anywhere and the group is rolled back and its fallback tried. npm projects get a second pass that pins still-vulnerable transitive packages with `overrides`. Your working tree is untouched unless you pass `--write`. |
| **report** | `report.md`, `evidence.json`, `vex.openvex.json`, `sbom.cdx.json`: findings, scores and reasons, every group with its diff, test timings and the failing output for rollbacks, what was deferred and why, and a rescan of the result. |

Stdlib only. Python 3.10+. No API keys.

## Results

### Demo targets, full runs

I ran `python -m rollguard apply examples/<name> --out-dir docs/demo/<name>` on
the three demo targets on 2026-12-07, online with an empty Rollguard cache, on a
Windows 11 laptop with 8 GB RAM (pip and npm package caches and the two Alpine images were already local). The
flask-app row is from a rerun on 2026-12-17 on the same laptop, with the
advisory data recorded in `tests/fixtures/cache` (`--offline --no-syft`), after
runtime dependencies stopped being written off as unused. The
full reports are committed under [docs/demo/](docs/demo/).

| target | found | groups kept | rolled back | findings fixed (rescan) | still open | scan | apply + verify | wall |
|---|---|---|---|---|---|---|---|---|
| [flask-app](examples/flask-app) | 33 in 5 of 5 packages | 3 | 1 | 25 | 8 | 0.2 s | 299.6 s | 319 s |
| [express-app](examples/express-app) | 23 in 9 of 65 packages | 3 | 0 | 21 | 2 | 13.6 s | 36.2 s | 53 s |
| [docker-base](examples/docker-base) | 26 in 5 of 11 OS packages | 1 | 0 | 26 | 0 | 13.1 s | 15.4 s | 31 s |

What happened in each:

**flask-app.** G1 moved jinja2 3.1.2 to 3.1.6 and requests 2.25.1 to 2.33.0
(patch and minor): tests and the behaviour probe passed, kept. G2 was the
coupled major, flask 3.1.3 plus werkzeug 3.1.9, which would have cleared
every Flask and Werkzeug advisory. Install passed, tests failed:

```
ImportError: cannot import name 'Markup' from 'flask'
```

Flask 3.0 removed `flask.Markup` and the demo app still imports it, which is
exactly the kind of break a version bot ships as a red PR. Rollguard rolled G2
back, reinstalled, and tried the fallback G2b: flask 2.2.5 plus werkzeug
2.3.8, the best fixes inside the current major lines. Tests passed, kept. The
leftover pyjwt 1.7.1 has 12 advisories and nothing in the app imports it. It
is still a runtime pin, and a runtime pin is never written off as unused, so
its major upgrade to 2.15.0 ran as its own group G3: tests and the behaviour
probe passed, kept, all 12 cleared. The 8 still open are 7 Werkzeug and 1
Flask advisories that need the major upgrade, which now needs a one-line code
change (`from markupsafe import Markup`) by a human.

**express-app.** G1 took express 4.17.1 to 4.20.0 and lodash 4.17.15 to
4.18.1. G2 took jsonwebtoken 8.5.1 to 9.0.0, a major that the tests accepted.
The rescan showed qs, body-parser and path-to-regexp still vulnerable under
the new express, so the second pass added npm `overrides` (G3) and that passed
too. The 2 left are `send` 0.18.0 and `cookie` 0.6.0, whose fixes are 0.x
minor bumps, which SemVer treats as breaking, so Rollguard leaves them for a
person. The top finding, lodash CVE-2021-23337, scored 89/100 (P1) on a
FIRST EPSS of 20.6% (score date 2026-12-07) plus a direct import in
`app.js`.

**docker-base.** `alpine:3.14.0` to `alpine:3.14.10`; the image was built and
`GET /health` answered 200 before and after; the rescan of the new image
found 0 of the 26 OSV advisories. The report also says why that number is
not the whole truth: Alpine 3.14 has been end of life since 2023-05-01
(endoflife.date), the advisory feed stops tracking a branch at EOL, and the
real fix is moving release line, which Rollguard deferred to a human.

### Rerun for this README (2026-12-17, same laptop, offline advisory data from `tests/fixtures/cache`)

| command | result | time |
|---|---|---|
| `python -m unittest discover -s tests` (Python 3.13.2) | `Ran 376 tests` ... `OK` | 234 s |
| `python -m rollguard scan examples/flask-app --offline --cache tests/fixtures/cache --no-syft` | `5 components, 33 findings` | 3.8 s |
| `python -m rollguard plan examples/flask-app --offline ...` | G1 low (jinja2, requests), G2 risky coupled flask + werkzeug major with fallbacks, G3 risky pyjwt major | 2.8 s |
| `python -m rollguard apply examples/flask-app --offline ... --out-dir out` | `found 33, groups kept 3, applied unverified 0, rolled back 1, fixed 25, remaining 8` | 319 s wall, of which apply 299.6 s |

The apply rerun is the run behind the flask-app row above. Almost all of the
time is pip installing four package sets into the workspace virtualenv. The full
console output is [docs/demo.txt](docs/demo.txt).

## Why this exists

Finding vulnerable dependencies is a solved problem: Dependabot, Renovate,
osv-scanner, Trivy and Grype all do it well. What still eats my time is what
comes after: is this upgrade safe, does anything import that package at all,
which of forty alerts do I touch first, and what do I do when the fix breaks
the build. The bots open a pull request and let CI fail it; `osv-scanner fix`
rewrites the lockfile and its docs say plainly that running the tests is up
to you. Nobody backs the change out and tries a smaller one.

So Rollguard closes that loop:

```
scan -> prioritize -> plan -> apply one group -> verify -> keep or roll back -> report
```

The survey behind that claim, with sources, is in [docs/RESEARCH.md](docs/RESEARCH.md).

## How it compares

Each row is what that tool's own documentation says, as summarized with
links in [docs/RESEARCH.md](docs/RESEARCH.md). These tools are good at what
they do, and Rollguard uses OSV data and accepts `syft` output rather than
replacing them.

| | Dependabot security updates | Renovate | `osv-scanner fix` | Trivy / Grype | Rollguard |
|---|---|---|---|---|---|
| Category | hosted update bot | update bot (hosted or self-run) | guided remediation CLI | scanners | remediation CLI |
| Finds vulnerable versions | yes (GitHub Advisory Database) | yes (GitHub alerts, or OSV with `osvVulnerabilityAlerts`) | yes (OSV) | yes | yes (OSV, online or offline zips) |
| Changes your manifests | opens a PR to the minimum patched version | opens PRs, groups by rules | rewrites npm and Maven manifests and lockfiles | no | edits pins in a worktree; `--write` copies them back |
| Runs your tests before keeping a change | CI runs after the PR exists | automerge only when CI passes | no, left to the user | no | yes, plus container smoke check and behaviour diff |
| Backs out a failing upgrade and tries a smaller one | no, the red PR stays open | no, the PR stays open | no | no | yes, same-major fallback per risky group |
| Uses reachability | no | no | call analysis for Go and Rust (scanner) | | import-level, Python and JavaScript |
| Uses KEV / EPSS in the decision | no (alerts view can show EPSS) | | | | yes, in a 0 to 100 score with reasons |
| VEX | | | | accept VEX input | writes OpenVEX |
| Ecosystems it can fix | many | many | npm, Maven | (scan only) | PyPI requirements and `pyproject.toml` pins, npm, Docker base image tags |

Blank cells mean I did not find it in their documentation, not that it is
absent.

## When not to use it

- You want pull requests opened for you on a schedule. That is what
  Dependabot and Renovate are for; Rollguard writes a branch and a
  `report.md` you can paste into a PR, but `apply --pr` is still on the
  [roadmap](docs/ROADMAP.md).
- Your stack is Maven, Gradle, Cargo or Go module bumps. Rollguard scans
  `go.mod` but does not edit it, and the JVM and Rust ecosystems are not
  covered yet.
- You need symbol-level proof that vulnerable code is not called. Rollguard's
  reachability is import-level. For Go, `govulncheck` answers at the symbol
  level.
- You are pointing it at code you would not run. `apply` runs the project's
  installer and tests (see [SECURITY.md](SECURITY.md)). `scan`, `plan` and
  `report` do not execute project code.
- The vulnerable packages are ones your Dockerfile installs on top of the
  base image. Only the base image inventory is covered today.

## Architecture

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart LR
    A[manifests<br/>+ Dockerfile] --> B[scan<br/>SBOM, OSV, KEV, EPSS,<br/>import reachability]
    B --> C[plan<br/>smallest clean version,<br/>groups + fallbacks]
    C --> D[apply one group<br/>in a git worktree]
    D --> E{verify<br/>install, tests,<br/>smoke, behaviour}
    E -- pass --> F[commit, next group]
    E -- fail --> G[roll back,<br/>try fallback]
    G --> D
    F --> H[rescan + report<br/>report.md, evidence.json,<br/>OpenVEX, CycloneDX]
```

Module by module, with trust boundaries: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
A guided code tour: [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md).

## Usage

```bash
python -m rollguard scan examples/flask-app --explain           # findings with the reasoning
python -m rollguard plan examples/flask-app                     # grouped plan and diffs, changes nothing
python -m rollguard report examples/express-app --out-dir out   # report files without applying
python -m rollguard apply examples/flask-app --out-dir out      # worktree, verify, roll back, report
python -m rollguard apply path/to/project --write               # copy verified changes back into the tree
```

Offline:

```bash
python -m rollguard db PyPI npm --osv-db ~/.osv                 # downloads <ECOSYSTEM>/all.zip
python -m rollguard scan . --offline --osv-db ~/.osv            # no network at all
python -m rollguard plan examples/flask-app --offline --cache tests/fixtures/cache   # replay recorded data
```

### The dev-major lane (opt in)

By default a fix that needs a major upgrade of a development-only package
the import scan found no path to is deferred by policy, and the OpenVEX file
marks the advisory `not_affected` (`vulnerable_code_not_in_execute_path`).
The packages this fits are test runners and build tools: virtualenv, pytest,
pip. A package the project declares for run time is never shown unused (see
"Runtime dependencies" below), so its major is planned and left to the tests.

How often that verdict comes up depends on what the scan can read. In the
field trial of 2026-12-17 (20 open source projects, 508 advisories, workflow
run 50072337834, commit 0d7696f) 160 advisories were in packages the code
reaches, 348 came out `unknown` and none came out not imported, so this
policy deferred nothing. Of the 348, 256 are in packages that a string or a
run file names, or that such a package pulls in; 250 of the 348 are in one
project, whose npm build tools bring in a large tree. The other 92 are in
packages whose import names were not known, because the trial scans a fresh
checkout with nothing installed. Scan a project with its virtual environment
in place and those can get a verdict.

`rollguard apply . --dev-major`, or `"policy": {"dev_major": true}` in
rollguard.json, plans each of those majors in place of deferring it, as its
own risky group of kind `dev-major`, after every other group:

- Why it is reasonable to try: no application code imports the package, so
  the upgrade cannot break an application import. A test runner is
  exercised by the test run itself; a linter or formatter the tests never
  call is not, so its upgrade passes untested.
- Why it is still off by default: it is a major upgrade, and "nothing
  imports it" is an import level check, not a call graph. The table below
  lists the ways a package can run with no import that Rollguard looks for.
  What it can still miss follows the table.
- What protects you: the group is verified like any other. Install, tests,
  smoke check and behaviour probe run with the new version; a failure rolls
  it back and the same-major fallback, when there is one, is tried.
- What the lane will not take: a major that apply cannot test (a
  `package.json` in a sub-project with no test command). It stays deferred,
  and the reason says so. If no test step runs at apply time, the group is
  reported as applied, unverified.

The plan and the report print that reasoning with the group. In the OpenVEX
file a kept dev-major upgrade is `fixed` with a `status_notes` line naming
the lane and the verification steps that ran and passed (with
`"install": false` it names the tests and not the install); one that was
rolled back stays `not_affected` and its impact statement says the upgrade
was tried and why it was undone. An imported package never enters the lane:
its majors are planned as risky groups as before. The lane does not depend
on `defer_unreachable_major`: with that set to false and `dev_major` on,
these majors are still labeled, planned last and reported as lane groups.

"Nothing imports it" is only claimed when the import names are known, never
guessed from the distribution name (djangorestframework is imported as
`rest_framework`, PyYAML as `yaml`, Pillow as `PIL`). The names come from the
installed metadata (`top_level.txt`, else the paths in `RECORD`) in the
project's `.venv` or `venv`, then from a short table of well-known names.
The interpreter running Rollguard is asked only when it lives inside the
project; any other interpreter holds other versions, whose module names are
not the project's. Installed names count as the full list only when the
installed version is the pinned one. When nothing knows a package, or any
first-party file imports by a computed name (`importlib.import_module(name)`,
`map(__import__, names)`, Django's `import_string(path)`, `require(name)`),
reachability is `unknown`: the report
says import use could not be established, the major does not enter the lane,
and the VEX file does not mark the advisory `not_affected`.

A package can also run with no import of its name. Each case below gives
`unknown`, not `not_affected`:

| how it is loaded | example | what Rollguard reads |
|---|---|---|
| a command or a setting in a file that is not source | `uvicorn` in a Kubernetes manifest, `flask run` in `Dockerfile.prod`, a preset in `.babelrc`, a builder in `angular.json` | every text file in the project except the ones listed below the table. A kind of file Rollguard does not know counts too. |
| an import a compiler or bundler adds | Babel writes `require("@babel/runtime/...")`, TypeScript with `importHelpers` writes `tslib`, the JSX transform writes `react/jsx-runtime`, Parcel puts `crypto-browserify` in place of `crypto` | a fixed list of those packages, `COMPILER_IMPORTS` in [rollguard/reach.py](rollguard/reach.py): the source never shows the import, so one of them is never shown unused |
| a driver behind a URL scheme or a backend path | `ENGINE: django.db.backends.postgresql`, `create_engine(os.environ["DATABASE_URL"])` load psycopg2; Sequelize loads `pg` | a fixed list of database, cache and broker drivers for PyPI and npm. The URL often exists only at run time, so a listed driver is never shown unused. |
| a plugin behind an entry point | pytest loads every `pytest11` plugin by name | `entry_points.txt` of installed distributions; any group other than `console_scripts`, `gui_scripts` or one named after the distribution itself |
| an npm plugin behind a short name | `extends: "airbnb"` loads eslint-config-airbnb; karma loads every `karma-*` it finds | the package's own name: one with `preset`, `plugin`, `config`, `loader`, `transform` or `reporter` as a word in it is never shown unused |
| a command named unlike its package | `"build": "tsc"` runs typescript; `py.test` runs pytest; `aws` runs awscli | `bin` in `package-lock.json` (version 2 and 3); in installed metadata, `console_scripts` and the script files `RECORD` lists. A `package.json` with no such lock next to it (a version 1 lock, a sub-project locked elsewhere) has no known commands, so nothing declared there is shown unused. |
| an npm package named in the source | `client: 'acme-db'`, `res.render('index.ejs')`, `@import '~bootstrap/...'` | every name in JavaScript and TypeScript source, style sheets and templates, in a string or not |
| an npm peer dependency | `react-dom`, which `next` loads and no package depends on | `peerDependencies` in the lock count as edges of the dependency graph |
| an npm package installed under another name | `"lodash4": "npm:lodash@4"`, required as `lodash4` | the `name` of each lock entry against the folder it is installed in |
| a package only one of those depends on | what psycopg, a plugin or `tsc` pulls in | the dependency graph |

Files the scan does not search for names (the exact patterns are `NOT_RUN_RE`,
`NOT_RUN_DIRS`, `SECRET_RE`, `SECRET_DIRS` and `LOGIN_DIRS` in
[rollguard/reach.py](rollguard/reach.py)):

- Lists of dependencies, where every package is named whether used or not:
  `.lock`, `.lockb`, `.lock.yaml`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`,
  `npm-shrinkwrap.json`, `.txt`, requirements files such as `base.in`, conda
  environments, `setup.cfg`, `poetry.toml`, `uv.toml`, `Cargo.toml`, SBOMs
  (`bom.json`, `bom.xml`, `.cdx.json`, `.spdx.json`), and the dependency tables of
  `pyproject.toml`, `Pipfile` and `package.json`. The scripts, tasks and tool
  settings next to those tables in `package.json`, and the scripts and tasks
  in the other two, are searched. `package-lock.json` is read for command
  names and aliases only.
- Rollguard's own files: `rollguard.json`, `evidence.json`, `.openvex.json`.
- Prose, translations and patches: `.md`, `.rst`, `.adoc`, `.po`, `.pot`,
  `.patch`, `.diff`, and `README`, `CHANGELOG`, `LICENSE` and the like with no
  extension.
- Tests, CI and developer tooling, because what they run is not the product:
  `.github/`, `.circleci/`, `.gitlab/`, `.devcontainer/`, `.vscode/`,
  `.idea/`, `.gitlab-ci.yml`, `.travis.yml`, `azure-pipelines.yml`,
  `bitbucket-pipelines.yml`, `tox.ini`, `pytest.ini`, `mypy.ini`,
  `.pre-commit-config.yaml`, `.readthedocs.yaml`, `mkdocs.yml`, `codecov.yml`,
  `dependabot.yml`, `renovate.json`, `.coveragerc`, `.gitignore`,
  `.gitattributes`. Python and JavaScript source in those folders is read.
- Files that may hold secrets, which are never opened: `.env`, `prod.env`,
  `.env.local`, `.env-prod`, `.envrc`, `.npmrc`, `.yarnrc`, `.yarnrc.yml`,
  `.pypirc`, `pip.conf`, `pip.ini`, `.netrc`, `_netrc`, `.git-credentials`, `.pgpass`, `.htpasswd`,
  `.dockercfg`, `.vault-pass`, `credentials.json`, `secrets.yaml`, `.tfvars`,
  `.tfstate`, `service-account.json`, `id_rsa`, `.pem`, `.key`, `.ppk`, `.p12`, `.pfx`, `.jks`,
  `.keystore`, `.kdbx`, `.keytab`, `.bak` copies of these, `.ssh/`, `.gnupg/`,
  and the `config` file of `.aws`, `.kube` and `.docker`. A verdict that
  nothing uses a package gives their number and names the first one.
- Files over 2 MB that are not source. The verdict gives their number and
  names the first one.
- `node_modules`, virtual environments, `dist` and `build`.

A file or directory that cannot be read makes every unimported package
`unknown`, and the verdict names it. So does a link that leads out of the
project or to one of the places listed above: it is not followed. The scan reads the directory it is given and
nothing above it, so when a compose file or a Procfile in a parent folder
starts the service, scan from that folder. `setup.py` and `noxfile.py` are source: a
package named in a string there counts as named. An import of a submodule
counts for the package (`google.protobuf.json_format` is protobuf).

Runtime dependencies. A library the code imports can load another package
for an optional feature with no mention of it anywhere in the project:
Django's `ImageField` loads Pillow, FastAPI's form parsing loads
python-multipart, `pandas.read_excel` loads openpyxl. A compiler or bundler plugin outside the
list in the table can add an import of its own in the same way. No list
closes that class, so a package that may be needed at run time is not shown unused: when
nothing imports it the verdict is `unknown`, its major upgrade is planned as
an ordinary risky group that the tests judge, and no `not_affected`
statement is written. Only a package that every declaration marks as
development-only can be `not-imported`. Development-only means:

- `devDependencies` in package.json and entries marked `dev` in
  package-lock.json, unless the project also names the package as a peer
- an extra in `[project.optional-dependencies]`, or a group in
  `[dependency-groups]`, named for development work, such as `dev` or `test`;
  any other extra or group may be used at run time
- `[tool.uv] dev-dependencies`
- the `dev` category in a poetry.lock that records categories
- a requirements file named for development work: `requirements-dev.txt`,
  `dev-requirements.txt`, `requirements/test.txt`, unless a runtime
  requirements file includes it

Named for development work means one of the words dev, develop, development,
test, tests, testing, lint, ci and typing, set off by `-`, `_` or `.`, and no
word that says otherwise (`requirements-no-dev.txt`,
`requirements-dev-and-prod.txt`). A docs file does not count: a docs site can
be deployed. Every other entry counts as a runtime one, including all of a
uv.lock, whose development groups Rollguard does not tell apart.

Rollguard reads Python requirements from `requirements*.txt` and the files
they include, `pyproject.toml`, `poetry.lock` and `uv.lock`. A pin in a
development file proves little when the project also declares runtime needs
somewhere else, so in these cases nothing in Python is shown unused:

- no runtime requirement was found at all
- a runtime requirement is anything but a name, versions and a marker: an
  extra (`fastapi[standard]`), a URL, a local path, an archive
- a runtime file includes one that is not there or is outside the project
- next to any of these files, or in a folder above them, there is a Pipfile,
  a conda `environment.yml`, or a `setup.py` or `setup.cfg` with requirements
- a `pyproject.toml` has dynamic dependencies, or is a Poetry one with no
  lock

A runtime list under any other file name is not seen.

Read a `not_affected` statement as "nothing imports or names it", which is
what its impact statement says. A name set only in one of the files left out
above is the case to check by hand.

A `not-imported` verdict lists the names that were searched for, so the
claim behind a `not_affected` statement can be checked by hand.

`unknown` counts as reachable when planning. Only a package shown to be
unused is deferred or sent to the dev-major lane; a major upgrade of a
package whose use could not be established is planned as an ordinary risky
group, verified and rolled back like any other, and its reason says why it
was not deferred.

### The transitive-major lane (opt in)

A vulnerable npm package the project does not declare itself is fixed with an
`overrides` entry, after the direct bumps. By default the override stays
inside the major line of every installed copy, because the packages that pull
it in were written for that line. That leaves a package open when its only
clean version is in the next major, or when copies from two major lines are
installed and one override has to serve both.

`rollguard apply . --transitive-major`, or `"policy": {"transitive_major":
true}` in rollguard.json, plans those as well: one risky group of kind
`transitive-major` per `package.json`, after that file's overrides inside the
major line.

- The target is the lowest version at or above the highest installed copy
  that no advisory covers. An override names one version for every copy, so
  it never goes below a copy that is already newer.
- Why it is off by default: the override forces a parent onto a major it
  does not declare. It can break at run time in ways no resolver sees.
- What protects you: `npm install --package-lock-only --ignore-scripts`
  regenerates the lock and has to accept every override, and the new lock may
  hold no copy at another version (npm can exit 0 and leave one, for example
  under a nested override or an alias). A refusal rolls the group back, then
  its packages are retried in halves and one at a time, so a refused override
  does not cost the ones retried without it. The attempt budget (`retry`, 8
  attempts by default) limits this: packages it does not reach stay rolled
  back. A `package.json` at the root of a Node project is then installed and
  tested like any group. A sub-project is verified by its configured test or
  build command (`"subprojects"`, see "npm sub-projects"). If no test command
  runs, in either place, the group is reported as applied, unverified and
  `--write` leaves it in the workspace.
- What it leaves alone: a package whose `overrides` entry is already an object
  or a `$name` reference, and one with a copy the lock records at something
  other than a plain version, such as a GitHub reference. The deferral says
  which.

Without the lane, the deferral says what it would take: `the lowest version
clear of these advisories is 4.1.1, a major jump from an installed copy
(3.14.1, 4.1.0)`. A package with no clean version at all is not offered the
lane, and its reason starts with `no fixed version:`. When the only clean
version is a prerelease, is deprecated or is missing from the registry, the
reason names it and says so, and when the registry could not be read it says
that a fix is not known. A kept override that still leaves an advisory says the
same: which later version clears it (`partial fix: ... the next version that
clears it is 7.1.0`), that none is published, or that it is not known.

### Scan scope

A scan counts the manifests of the project, not of everything checked in next
to it. Below the directory you scan, these directory names are left out by
default, at any depth: `examples`, `example`, `samples`, `sample`, `demo`,
`demos`, `docs`, `doc`, `fixtures`, `testdata`, `test_data`, `test-data`,
`vendor`, `vendored`, `_vendor`, `third_party`, `third-party`, `thirdparty`,
`bower_components`, `jspm_packages`, `site-packages`, `.yarn` and
`.pnpm-store`. `.git`, `node_modules`, virtualenvs and build output were
already skipped. `tests/requirements.txt` stays in scope; `tests/fixtures/`
does not.

Nothing is left out silently. Every scan prints a `scan scope:` note per
directory, quickstart lists them under the manifests it read, and report.md
has a "Scan scope" section naming each directory and the manifest files in
it; `evidence.json` carries the same under `scan_scope`.

- `--include DIR` (repeatable) scans one of those directories anyway, for
  example `--include examples/react-spa`.
- `--no-default-excludes` scans everything.
- In rollguard.json: `"scan": {"include": ["examples/react-spa"], "exclude":
  ["services/legacy"], "default_excludes": true}`. `exclude` takes directory
  names or relative paths.

The rule applies below the scan root only, so `rollguard scan
examples/flask-app` scans that example as before.

When the project's own tests fail before any change, apply stops and
report.md shows the end of the failing step's output under "Changes", so the
reason for a red baseline is in the report and not only in the CI log.

Useful flags: `--fail-on P1` (exit 1 for CI gates), `--no-git` (copy mode),
`--keep` (keep the workspace), `--no-docker`, `--no-images`, `--no-syft`,
`--json`, `--sbom`.

### Kept, applied unverified, rolled back

Every group that apply tries ends in one of three states, and the plan, the
report, the exit summary, the OpenVEX file and the action outputs keep them
apart:

| state | meaning |
|---|---|
| kept | every verification step passed and at least one of them exercised the changed file |
| applied, unverified | the steps that ran passed, but none of them reads the changed file |
| rolled back | a step failed; the files were restored and the fallback, if any, was tried |

Passing tests say nothing about a file the tests never read. A Dockerfile is
exercised only by the container smoke check of that Dockerfile, so with
`--no-docker`, without docker, or with `"smoke": {"enabled": false}` a base
image group is applied, unverified. The same holds for a `package.json` that
is not at the root of a Node project (a JavaScript app below a Python
project): npm regenerates its lock, but unless a test command is configured
for that sub-project its changes are applied, unverified (see "npm
sub-projects" below). `rollguard plan` says so in advance on a
`verification:` line. An unverified group is committed on the remediation
branch with `[applied, unverified]` in the subject and appears in the report
with its diff, but `--write` does not copy it into your tree, and OpenVEX
`fixed` statements that depend on it carry a `status_notes` line.

Base images stay in their release line. The line is the first two numbers of
the tag (`python:3.12`, `alpine:3.21`). `3.14.10-slim` moves to
`3.14.11-slim` as a low risk group. A floating tag such as `python:3.12`
already follows its line on every rebuild, so `3.15` is deferred as a human
decision; with `"policy": {"allow_image_line_change": true}` it is planned as
a risky group instead. A `FROM python:${PY_VERSION}` line is never rewritten
to a literal: Rollguard edits the `ARG PY_VERSION=` default when the tag can
be expressed that way, and defers with the reason when it cannot.

Tests never run in the interpreter Rollguard itself runs in. For a Python
project, or any command that uses `{python}`, apply creates
`.rollguard-venv` in the workspace and puts it first on `PATH`. With
`"install": false` the environment is still created and left empty, so a test
command that installs its own packages writes into the workspace. If the
environment cannot be created the step fails and nothing runs. Use
`{python}` rather than a bare `python` in commands: on Windows a bare name
can still resolve to the host interpreter. The test command may run for
`"test_timeout"` seconds (default 1800, or `--test-timeout` on apply).

### When a group fails: split and retry

A low risk group holds every patch and minor bump of one manifest, so one
package that pip refuses used to take the whole group down with it (in the
field trial, 73 advisories were rolled back over a single conflicting pin).
Now a failed group of several packages is rolled back, then split:

1. Its packages are retried in halves, first half first, each on top of what
   already passed. A half that fails is halved again.
2. A package that fails alone is the culprit. Only it stays rolled back, and
   the report names it next to the end of the failing step's output.
3. Everything that passed is kept, one commit per retry in git mode.

Every retry is a full apply, verify, keep or roll back step, so the workspace
never holds a state the tests did not accept. The order depends only on the
plan, so two runs retry the same sets in the same order. A coupled group
(packages that only install together) is one unit and is never split; so are
several pins of one package.

The work is bounded per failed group by `"retry"` in rollguard.json:
`{"split": true, "max_attempts": 8, "max_seconds": 1800}`. A fallback that
fails is a group of its own and gets its own budget. Members not
reached before the budget ran out stay rolled back and the report says they
were not retried; they are not blamed. `--no-split` on apply restores the old
whole group rollback, `--split-attempts N` sets the attempt budget. In the
report the failed group is marked `FAILED, SPLIT AND RETRIED` and is counted
as split, not as rolled back; its retries are listed as `G2.1`, `G2.2` and so
on with their own outcome.

### Configuration: rollguard.json

```json
{
  "name": "flask-demo",
  "scan": {"default_excludes": true, "include": [], "exclude": []},
  "internet_facing": true,
  "test_command": null,
  "test_timeout": 1800,
  "install": true,
  "behaviour_command": ["{python}", "behaviour.py"],
  "behaviour_must_match": false,
  "install_requirements": null,
  "smoke": {"enabled": "auto", "port": 8080, "path": "/health", "expect_status": 200},
  "constraints": {"requests": "<3"},
  "policy": {"defer_unreachable_major": true, "allow_major": true, "allow_image_line_change": false},
  "ignore": []
}
```

`{python}` is the workspace virtualenv's interpreter. Without a
`test_command`, Rollguard runs `python -m unittest discover` for Python and
`npm test` for Node.

The file comes with the repository being scanned, so every value is checked
before it is used. A file that is not UTF-8 JSON, is larger than 1 MB or is
nested too deeply, and a setting of the wrong type or out of range, stop the
run with one line that names the setting, and exit code 2:

```
rollguard: error: rollguard.json: policy.allow_major must be true or false, not "no"
```

`null` means the default. A `--config` path that does not exist is an error.

### Co-upgrades: when another pin blocks the fix

Two things stop a single pin from moving. Another pinned package requires
the old version (virtualenv 20 requires `filelock<4`, so filelock cannot
reach its fixed release alone), or the fixed release requires more than
another pin gives (aiohttp 3.14 requires `yarl>=1.17` while yarl is pinned at
1.9). In the field trial the first case left 43 advisories deferred and the
second made pip refuse a whole group.

The planner now works out the smallest set of pins that has to move together
(`rollguard/coupgrade.py`), from the same `requires_dist` metadata the
installer's resolver reads, without installing or running anything:

- a pinned dependent whose requirement the fixed version breaks moves to its
  lowest newer release that accepts the fix;
- a pinned requirement of the fixed version that is too old moves to the
  lowest release that satisfies it;
- every added move is checked the same way until nothing is violated.

The set becomes one coupled group, `co-upgrade A x -> y + B p -> q (coupled:
B p requires A<y)`. It is low risk when every jump is a patch or minor and
risky when any is a major, and it is installed, tested and rolled back as one
unit. In apply, a coupled group first goes through pip's own resolver as a
dry run inside the project's virtual environment (`pip install --dry-run -r
<file>`, nothing installed); a refusal rolls the group back with pip's
message, any other dry run failure is recorded as inconclusive and install
and the tests decide.

A set stays inside one environment. Two manifests that pin some package at
different versions cannot be installed together (a `requirements-docs.txt`
with its own old pytest next to `requirements-dev.txt`), so a pin in one
neither blocks a fix in the other nor moves with it; each file gets its own
set when it has its own fix to make. Manifests that pin nothing differently
count as installed together: there the same pin of the package being fixed
moves in every file, in the same group. A base file can be installed with
two files that are never installed with each other (`requirements.txt` with
the dev file, and with the docs file). When the pins that would have to move
sit in both, no single install can verify them as one group, so the set is
not built: the fix is planned alone or deferred, and its reason names the two
files. The same holds when a second file the set would edit is also installed
with a pin that refuses the move; the reason then names that pin.

The pass knows what the rest of the plan does. Blocked fixes are solved
first, and a dependent that has to move is tried at the version the plan
already moves it to before the lowest-first search: filelock's fix needs a
virtualenv that accepts filelock 4, and the virtualenv major the plan makes
anyway is that release, so both go into one set with the distlib,
platformdirs and packaging pins that virtualenv release needs. The
lowest-first search reads at most 40 releases of one dependent, then the
newest one; a deferral after that says how many releases were not checked
and never claims that none exists. A planned upgrade whose own set cannot be
worked out is still tried alone, and its reason says why.

The same pin moving to the same target in two manifests that are installed
together (`setuptools==80.10.1` in `requirements-bootstrap.txt` and in
`requirements.txt`) is one change with two edit sites, in one group. It is
kept or rolled back in both files, so the files never end up disagreeing and
a file is not reported as verified while the same upgrade fails next to it.

A pin with its own planned upgrade is checked at the version the plan moves
it to, not only at the one it has today. If B's own fix (1.5) requires `A<2`
while A is being fixed at 2.1, the two are not put in one install: B moves on
to its first release that accepts A 2.1, in the same coupled group, and B 1.5
stays as the fallback. If no such release exists, both changes stay planned
and each says `expect a conflict at install`, with the constraint. This is
one extra check per fix, not repeated: a chain of such clashes is still left
to the installer.

A fallback can hold fixes that do not depend on each other (the same-major
step of the lead, a companion's own fix). When a fallback fails it is split
like any other failed group, so the member that passes alone is kept.

When there is no solution the fix is deferred with the exact constraint, and
with the file and line of the pin that blocks: `co-upgrade not possible: B 1.0
requires A<2 and no newer B release accepts A 2.1; the blocking pin is B==1.0
in requirements-dev.txt:7`. A set is limited to 6 pins (`policy.co_upgrade_max`);
`"policy": {"co_upgrade": false}` switches the pass off. A set that needs a
major upgrade of a package nothing imports is deferred by policy like any
other unreachable major. A requirement the current pin already breaks comes
from a package installed somewhere else (another requirements file) and no
longer blocks a fix.

Limits: pins in requirements files and `pyproject.toml` only. Entries of a
`uv.lock` are left to `uv lock`, which resolves the whole lock itself, and
npm transitive packages to `overrides`. A requirement whose environment
marker excludes the interpreter Rollguard runs on (another Python version or
platform) is skipped, as pip skips it; markers it cannot read count as
applying. If the pass itself fails, the plan is still produced and a note
says so.

### Compiled requirements, lock files and what gets installed

A compiled `requirements.txt` (pip-compile, `uv pip compile`) and a `uv.lock`
are outputs. Rollguard looks for the input a pin comes from and keeps the two
consistent:

- The inputs are the files named in the compile header, else the `.in` file
  with the same stem, plus `pyproject.toml` and `setup.cfg` next to a
  `requirements.txt`. For `uv.lock` the input is the `pyproject.toml` beside it.
- An input that pins the same version exactly is edited in the same group as
  the compiled pin. An input that declares a range bounds the target: the plan
  picks a fix inside the range, or defers with the file and line that holds it.
- `uv.lock` entries are upgraded with `uv lock --upgrade-package name==version`
  after any pin in `pyproject.toml` was edited, and the lock is checked to have
  moved. That covers direct and transitive packages. The plan shows the
  command; apply rolls the group back if uv refuses or leaves the old version.
  Without `uv` on PATH the entry is deferred with that command as the reason.
  A pin in `pyproject.toml` is never edited next to a `uv.lock` that cannot be
  regenerated. The pin can sit in any dependency array of `pyproject.toml`:
  `[project] dependencies`, `[project.optional-dependencies]`, a PEP 735
  `[dependency-groups]` group or `[tool.uv] dev-dependencies`. Only the
  version characters change; quotes, markers, comments and
  `{include-group = "..."}` entries stay as they are.
- `poetry.lock` entries are upgraded with `poetry update --lock <package>`
  when `poetry` is on PATH (see "Partial fixes and Poetry locks" below);
  without it they are deferred with that command as the reason.
- Deferral reasons name the lock file and the real parent ("locked in uv.lock
  (pulled in by flask)"); npm wording is only used for npm packages.

The install step installs the first `requirements*.txt` in the project root
and every requirements file the plan changes, one pip run per file in sorted
order; a file already included with `-r` is left to pip. Set
`"install_requirements": ["requirements.txt", "requirements-dev.txt"]` to
choose the list yourself. With a `uv.lock` in the root and `uv` installed, the
locked set (`uv export --frozen`) is installed in place of the loose
`pyproject.toml` list.

Rescan numbers always add up: findings fixed plus findings still open equals
findings found, and still open plus new equals what the rescan reports. A
finding is one advisory on one package in one file, so the same advisory in
`requirements.txt` and `uv.lock` is two findings and fixing one of them counts
as one.

### npm sub-projects

A `package.json` with a `package-lock.json` that is not at the root of a Node
project is a sub-project: a frontend below a Python backend, a second package
in a Node repository. Each one is planned on its own (direct bumps per lock,
and one `overrides` group per lock for transitive packages), and when a group
edits its `package.json` apply now does what was missing in the field trial,
where a frontend's advisories stayed open because its lock was never regenerated:

1. `npm install --package-lock-only --ignore-scripts --no-audit --no-fund`
   runs in the sub-project directory. It rewrites the lock from the edited
   `package.json`, creates no `node_modules` and runs no lifecycle script. The
   only network access is npm reading package metadata from the registry the
   project's own npm configuration names.
2. The new lock must hold what the plan asked for. If npm left a package at
   the old version, or npm is not installed, the group is rolled back, so a
   `package.json` never ends up disagreeing with its lock.
3. If rollguard.json configures a command for the directory, the sub-project
   is installed with `npm ci --ignore-scripts` and the command runs there:

   ```json
   {"subprojects": {"frontend": {"test_command": ["{npm}", "test"]}}}
   ```

   Pass and the group is kept; fail and `package.json` and the lock are both
   restored. `"install": false` skips the `npm ci`. Without a command the
   group is applied, unverified: the lock is consistent and the rescan sees
   the fix, but nothing exercised it, so `--write` does not copy it.

An `overrides` group at the root of a Node project goes through steps 1 and 2 as
well, before the root install and tests.

Install scripts are never run for a sub-project. The test command you
configure is your project's code and runs like the root test command does.
Only npm locks are handled; pnpm and yarn lock files are not read.

The default scan scope still applies: a sub-project under `examples/`,
`vendor/` and the like is left out unless you pass `--include <dir>`. So that
the headline number is not mistaken for the whole tree, a scan now counts the
advisories in the directories it left out (inventory and OSV matching only,
nothing is scored or planned) and the report's "Scan scope" section shows
them per directory: "These directories hold N advisories that the headline
number of M findings does not include". `"scan": {"count_excluded": false}`
skips that count.

## Use it in CI

Rollguard is also a composite GitHub Action (`action.yml` in this repository).
It needs Python 3.10+ on the runner and installs nothing.

```yaml
permissions:
  contents: read
jobs:
  rollguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - uses: Saivignesh-1177/rollguard@v0.2.0   # pin to the full commit SHA of the release you reviewed
        id: rollguard
        with:
          mode: plan          # scan | plan | apply
          paths: .            # one per line or comma separated
          fail-on: P1         # fail the job on an open P1; empty never fails
```

| input | default | meaning |
|---|---|---|
| `mode` | `scan` | `scan` findings only; `plan` findings and the grouped plan; `apply` applies each group in a git worktree, runs your installer and tests, rolls back failures. `scan` and `plan` run no project code. |
| `paths` | `.` | project directories |
| `fail-on` | empty | `P1` to `P4`; after apply it looks at what the rescan still finds |
| `report-dir` | `$RUNNER_TEMP/rollguard-report` | report.md, evidence.json, OpenVEX, SBOM, summary.md |
| `offline`, `cache` | `false`, empty | replay recorded advisory data, no network |
| `no-docker` | `false` | skip the container smoke check in apply |
| `open-pull-request` | `false` | apply only: push the verified branch to this same repository and open one pull request |
| `pull-request-base`, `token` | branch run on, `github.token` | used only when `open-pull-request` is `true` |

Outputs: `findings`, `findings-remaining`, `findings-fixed`,
`highest-priority`, `groups-planned`, `groups-kept`, `groups-unverified`,
`groups-rolled-back`,
`report-dir`, `pull-request-urls`. The step also writes a job summary with
the findings and groups.

Permissions:

- `scan` and `plan` need only `contents: read`.
- `apply` without a pull request needs only `contents: read`. It runs your
  installer and tests, like your own CI does.
- `apply` with `open-pull-request: true` needs `contents: write` and
  `pull-requests: write` on that job, and the repository setting that lets
  Actions create pull requests. It pushes only to the repository the workflow
  runs in. It refuses to open a pull request on `pull_request` events, and
  refuses `apply` entirely on `pull_request_target`, `workflow_run` and
  `issue_comment`, where a workflow can hold a write token while looking at
  code from a fork.

Inputs reach the action's code through environment variables only, never
by interpolation into a shell line. Copyable workflows are in
[examples/workflows/](examples/workflows/): `rollguard-scan.yml` (plan on pull
requests, read-only) and `rollguard-apply-pr.yml` (weekly apply that opens one
pull request in your repository). This repository tests the action against
the bundled demos in [.github/workflows/action-test.yml](.github/workflows/action-test.yml).

### Partial fixes and Poetry locks

**Partial fixes.** When the chosen version does not clear every advisory of
its package (the same-major fallback after a failed major, or a version held
back by another pin), the plan, the report and the evidence say exactly what
is left: which advisories the new version still has, the next version that
clears them, and why that one was not chosen.

```text
   protobuf 3.20.1 -> 3.20.3 (patch); clears 3, leaves 1
      partial fix: 3.20.3 still has <advisory id>; the next version that clears it is 5.29.5
      (major from 3.20.1); not chosen because it is a major upgrade, which is planned as
      its own risky group or deferred by policy
```

report.md gets a "Partial fixes" table for kept groups, and each change in
`evidence.json` carries `partial: {next_version, bump, why_not}`.

**Poetry locks.** With `poetry` on PATH an entry of `poetry.lock` is planned
as a lock change: apply runs `poetry update --lock --no-interaction <package>`
in the lock's directory (the lock is rewritten, nothing is installed) and
checks that the package is now at or above the planned version. Poetry picks
the newest version the constraints in `pyproject.toml` allow, so the result
can be newer than the planned minimum but never outside what the project
declares. If poetry fails or leaves the package below the target, the group
is rolled back. A fix that needs a major upgrade is deferred with the reason:
`poetry update` does not leave a caret constraint, so raise the constraint
yourself. Rollguard's install step does not read `poetry.lock`, so the group
is applied, unverified unless your `test_command` runs `poetry install` or `poetry sync` (for example
`["bash", "-c", "poetry install && poetry run pytest"]`). Without poetry the
entry is deferred with the command to run.

## Field trials

[trials/](trials/) holds 20 public Python projects picked by stated criteria
(permissive license, active in the last six months, tests that run on a stock
runner, pinned manifests Rollguard reads) and a manual workflow,
[.github/workflows/trials.yml](.github/workflows/trials.yml), that runs scan,
plan, apply and verify on each inside a GitHub-hosted runner with a read-only
token and no secrets. It never pushes to, comments on or opens anything on
those projects. `trials/report.py` turns the result artifacts into
`trials/RESULTS.md`, including Rollguard's own failures. No trial results are
published yet.

The report breaks the fix rate down by what happened to each advisory: fixed
(and how many of those came from groups applied without a test exercising
them), rolled back with the package that failed, deferred by policy, blocked
by other pins, transitive dependency (a package another one pulls in, whose
clean version is a major jump that only the transitive-major lane makes, is a
prerelease or deprecated, or could not be looked up),
unsupported ecosystem, no fixed version, partial fix, and separately the
advisories in example and vendored folders the scan left out.
Every advisory found is in exactly one category. `python trials/report.py
render <artifacts> --previous <an earlier RESULTS.md>` adds a before and
after table against a saved run. A candidate can opt in to what is off by
default: `include` (directories outside the default scan scope, for example
an example app with its own `package-lock.json`), `dev_major: true`,
`transitive_major: true`, `tools: uv` and a larger `retries` budget;
`trials/candidates.yml` documents each.

## Tests

```bash
python -m unittest -v
```

No network needed (the count is in the rerun table above, with its date): version ordering for PEP 440, SemVer, dpkg and apk;
OSV range evaluation; CVSS 3.1 against known vectors; scoring; reachability;
every parser; offline end-to-end scans and plans of all three demos from
recorded OSV, EPSS, KEV, PyPI, npm and Docker Hub responses
(`tests/fixtures/cache`, refreshed with `scripts/record_fixtures.py`);
an offline-zip scan; and apply on a synthetic project covering rollback,
fallback, split and retry of a failed group, `--write`, behaviour diff, red baseline and git worktree branches;
the GitHub Action entry point and `quickstart`; and the field trial
runner and report renderer, against fixture results.
CI runs them on Python 3.10 and 3.12 with actions pinned by SHA.

## Limits I know about

- Reachability is import-level. It will call a package reachable when only
  an unused import touches it, and it can miss dynamic imports. VEX
  `not_affected` statements say this in their impact statement.
- CVSS 4.0 vectors are recognized but not scored; the advisory's severity
  label is used and the explanation says so.
- Python transitive dependencies come from PyPI metadata, not a lockfile,
  unless you use `poetry.lock` or `uv.lock`. Python edits rewrite exact `==` pins in
  `requirements*.txt` and in `pyproject.toml` dependency arrays; ranges are reported as not pinned.
  When a `requirements*.txt` and the `pyproject.toml` next to it pin the same package at the same
  version, that is one component and one finding (the finding's `also_declared` names the
  `pyproject.toml` line), and a plan edits both files together. Different versions stay separate.
  Verification installs `pyproject.toml`'s declared dependencies (optional groups included) along
  with `requirements*.txt`, without building the project, so an edited pin is really tested. Of the
  development groups (`[dependency-groups]`, `[tool.uv] dev-dependencies`) only the pins a group of
  the plan edited are installed that way: the project's own tooling installs the rest, and two
  groups need not fit in one environment. A
  `pyproject.toml` with no `[project]` dependencies (tool config only) doesn't make a project
  Python, and `package.json` keeps precedence over it. A pin that can't be edited in place is
  deferred with the reason.
- Non-registry packages from `uv.lock` stay in the inventory. The scan notes
  which entries were skipped when matching PyPI advisories.
- The image inventory covers the base image, not packages your Dockerfile
  installs on top.
- `apply` runs the project's installer and tests. Point it only at code you
  would run anyway. See [SECURITY.md](SECURITY.md).

More in [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) and what comes next in
[docs/ROADMAP.md](docs/ROADMAP.md).

## Contributing

Bug reports, parsers for new ecosystems and better reachability are all
welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md); issues labelled
[good first issue](https://github.com/Saivignesh-1177/rollguard/labels/good%20first%20issue)
are scoped to an afternoon. Questions go in
[Discussions](https://github.com/Saivignesh-1177/rollguard/discussions), and
security reports go through [SECURITY.md](SECURITY.md).

## License

Apache-2.0
