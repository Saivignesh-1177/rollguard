# Architecture

Rollguard is a pipeline of small stdlib-only modules. Each stage hands plain
dataclasses to the next, and every network answer goes through one caching
fetcher, which is what makes offline runs and the recorded test fixtures
possible. For a file-by-file reading order and a worked flask-app run, see
[WALKTHROUGH.md](WALKTHROUGH.md).

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart LR
    subgraph inputs[Project]
        M[requirements*.txt<br/>poetry.lock<br/>uv.lock<br/>pyproject.toml<br/>package-lock.json / package.json<br/>go.mod<br/>Dockerfile FROM]
        C[rollguard.json]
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
        E[report.md, evidence.json,<br/>vex.openvex.json, vex.csaf.json,<br/>sbom.cdx.json]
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
| `rollguard/cli.py` | `python -m rollguard {scan,plan,apply,report,db}` and the shared flags (`--offline`, `--cache`, `--osv-db`, `--no-syft`, `--no-docker`, `--fail-on`). |
| `rollguard/config.py` | Reads `rollguard.json`: exposure, test and behaviour commands, smoke settings, constraints, policy, ignores. |
| `rollguard/net.py` | `Fetcher`, the only HTTP client. Responses are cached by a hash of method, URL and body. In offline mode a cache miss raises `OfflineMiss` instead of reaching the network. `tests/fixtures/cache` is a recorded cache directory. |
| `rollguard/sbom.py` | Parsers that keep the file and line of every declaration, so the planner can edit that exact line. Merges `syft` output when it is on PATH. Writes CycloneDX 1.5. |
| `rollguard/dockerimg.py` | Runs a base image once with `docker run --rm --network none` and reads `/etc/os-release` plus the apk or dpkg database. Memoized in the cache. |
| `rollguard/osv.py` | Asks OSV for every advisory per package (the planner needs the history), evaluates OSV ranges, merges GHSA/PYSEC/CVE twins. Online API or offline `<ECOSYSTEM>/all.zip`. |
| `rollguard/intel.py` | CVSS 3.x base score from the vector (FIRST spec section 7.1), CISA KEV and FIRST EPSS. CVSS 4.0 is parsed but not scored. |
| `rollguard/reach.py` | AST import scan for Python, `require`/`import` scan for JavaScript, tests excluded. Marks a package `indirect` when an imported package depends on it. |
| `rollguard/registry.py` | PyPI, npm and Docker Hub metadata, PyPI `requires_dist` edges, endoflife.date lookups. Degrades to "unknown" rather than failing. |
| `rollguard/prioritize.py` | Score: severity up to 40, exploitation up to 35, reachability up to 15, exposure 10, halved with no import path. One sentence per component. |
| `rollguard/sources.py` | Finds the input of a compiled or locked pin (compile header, `.in`, `pyproject.toml`, `setup.cfg`): exact pins become extra edit sites, ranges become constraints. |
| `rollguard/scan.py` | Glue for inventory, images, OSV, reachability, intel and scoring. |
| `rollguard/plan.py` | Lowest version no advisory covers, filtered by constraints and other pins' `requires_dist`; low-risk and risky groups; coupled majors; same-major fallbacks; base image tags in the same line and variant; npm `overrides` second pass; unified diffs. |
| `rollguard/apply.py` | Workspace (git worktree on `rollguard/remediate-<stamp>`, or a temp copy), baseline check, one group at a time, commit on pass, restore the touched files from a snapshot and reinstall on failure, then the fallback. `--write` copies verified changes back. |
| `rollguard/verify.py` | Install, the project's tests, Docker build and HTTP smoke check, behaviour probe diff. Each step returns timing and an output tail for the evidence. |
| `rollguard/vex.py` | OpenVEX v0.2.0 statements: `not_affected`, `fixed`, `affected`. |
| `rollguard/report.py` | `report.md` for a pull request and `evidence.json` for auditors. |
| `rollguard/versions.py` | PEP 440, SemVer, dpkg and apk comparators behind one `compare()`. Never raises on odd input. |

## Trust boundaries

- `scan`, `plan` and `report` read files and call the advisory and registry
  APIs listed in [SECURITY.md](../SECURITY.md). They never execute project code.
- `apply` runs the project's installer, tests, behaviour command and Docker
  build. It is as trusted as running that project's test suite.
- Only package names and versions leave the machine. `--offline` makes that
  zero.
