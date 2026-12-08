# Architecture

SUTURE is a pipeline of small stdlib-only modules. Each stage hands plain
dataclasses to the next, and every network answer goes through one caching
fetcher, which is what makes offline runs and the recorded test fixtures
possible. For a file-by-file reading order and a worked flask-app run, see
[WALKTHROUGH.md](WALKTHROUGH.md).

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart LR
    subgraph inputs[Project]
        M[requirements*.txt<br/>poetry.lock<br/>uv.lock<br/>pyproject.toml<br/>package-lock.json / package.json<br/>go.mod<br/>Dockerfile FROM]
        C[suture.json]
    end
    subgraph scan[scan.py]
        S[sbom.py<br/>inventory + CycloneDX]
        D[dockerimg.py<br/>apk / dpkg inventory]
        O[osv.py<br/>OSV match, twin merge]
        R[reach.py<br/>import scan]
        I[intel.py<br/>CVSS 3.x, KEV, EPSS]
        P[prioritize.py<br/>0 to 100 score + reasons]
    end
    subgraph fix[plan.py / apply.py]
        PL[plan.py<br/>smallest clean version,<br/>groups, fallbacks, diffs]
        W[apply.py<br/>git worktree or copy]
        V[verify.py<br/>install, tests,<br/>container smoke, behaviour diff]
    end
    subgraph out[report.py / vex.py]
        E[report.md, evidence.json,<br/>vex.openvex.json, sbom.cdx.json]
    end
    N[(net.py Fetcher<br/>content-addressed cache)]
    M --> S
    S --> D
    S --> O
    O --> R --> I --> P
    C --> P
    P --> PL --> W --> V
    V -- pass: commit --> W
    V -- fail: restore snapshot, try fallback --> W
    V --> E
    P --> E
    O -.-> N
    I -.-> N
    PL -.-> N
```

## Modules

| module | role |
|---|---|
| `suture/cli.py` | `python -m suture {scan,plan,apply,report,db}` and the shared flags (`--offline`, `--cache`, `--osv-db`, `--no-syft`, `--no-docker`, `--fail-on`). |
| `suture/config.py` | Reads `suture.json`: exposure, test and behaviour commands, smoke settings, constraints, policy, ignores. |
| `suture/net.py` | `Fetcher`, the only HTTP client. Responses are cached by a hash of method, URL and body. In offline mode a cache miss raises `OfflineMiss` instead of reaching the network. `tests/fixtures/cache` is a recorded cache directory. |
| `suture/sbom.py` | Parsers that keep the file and line of every declaration, so the planner can edit that exact line. Merges `syft` output when it is on PATH. Writes CycloneDX 1.5. |
| `suture/dockerimg.py` | Runs a base image once with `docker run --rm --network none` and reads `/etc/os-release` plus the apk or dpkg database. Memoized in the cache. |
| `suture/osv.py` | Asks OSV for every advisory per package (the planner needs the history), evaluates OSV ranges, merges GHSA/PYSEC/CVE twins. Online API or offline `<ECOSYSTEM>/all.zip`. |
| `suture/intel.py` | CVSS 3.x base score from the vector (FIRST spec section 7.1), CISA KEV and FIRST EPSS. CVSS 4.0 is parsed but not scored. |
| `suture/reach.py` | AST import scan for Python, `require`/`import` scan for JavaScript, tests excluded. Marks a package `indirect` when an imported package depends on it. |
| `suture/registry.py` | PyPI, npm and Docker Hub metadata, PyPI `requires_dist` edges, endoflife.date lookups. Degrades to "unknown" rather than failing. |
| `suture/prioritize.py` | Score: severity up to 40, exploitation up to 35, reachability up to 15, exposure 10, halved with no import path. One sentence per component. |
| `suture/scan.py` | Glue for inventory, images, OSV, reachability, intel and scoring. |
| `suture/plan.py` | Lowest version no advisory covers, filtered by constraints and other pins' `requires_dist`; low-risk and risky groups; coupled majors; same-major fallbacks; base image tags in the same line and variant; npm `overrides` second pass; unified diffs. |
| `suture/apply.py` | Workspace (git worktree on `suture/remediate-<stamp>`, or a temp copy), baseline check, one group at a time, commit on pass, restore the touched files from a snapshot and reinstall on failure, then the fallback. `--write` copies verified changes back. |
| `suture/verify.py` | Install, the project's tests, Docker build and HTTP smoke check, behaviour probe diff. Each step returns timing and an output tail for the evidence. |
| `suture/vex.py` | OpenVEX v0.2.0 statements: `not_affected`, `fixed`, `affected`. |
| `suture/report.py` | `report.md` for a pull request and `evidence.json` for auditors. |
| `suture/versions.py` | PEP 440, SemVer, dpkg and apk comparators behind one `compare()`. Never raises on odd input. |

## Trust boundaries

- `scan`, `plan` and `report` read files and call the advisory and registry
  APIs listed in [SECURITY.md](../SECURITY.md). They never execute project code.
- `apply` runs the project's installer, tests, behaviour command and Docker
  build. It is as trusted as running that project's test suite.
- Only package names and versions leave the machine. `--offline` makes that
  zero.
