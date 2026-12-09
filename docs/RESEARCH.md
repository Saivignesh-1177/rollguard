# Research: how remediation is done today, and the gap

Short survey done before writing Rollguard (December 2026). Each tool is described
by what its own documentation says it does. Links are at the end of each
section.

## Version bump bots: Dependabot and Renovate

**Dependabot security updates** open a pull request that raises a vulnerable
dependency to the minimum patched version from the GitHub Advisory Database.
Version updates (non-security) follow a schedule from `dependabot.yml`, with
grouping rules. What it does not do on its own: run your tests before opening
the PR (CI does that after the fact, and a red PR just sits there), judge
whether the vulnerable code is used, or back the change out when it breaks.
Exploit likelihood is not part of the decision. GitHub's alert view can show
EPSS, but the bot opens the PR either way.

**Renovate** is the more configurable bot: package rules, grouping,
schedules, automerge when CI passes, `vulnerabilityAlerts` for GitHub alerts
and `osvVulnerabilityAlerts` to use OSV data directly. Automerge-on-green is
the closest thing to "verify then keep", but there is no notion of a smallest
change that clears every advisory, no reachability, and a failing upgrade is
left as an open PR rather than rolled back to a smaller fallback.

- https://docs.github.com/en/code-security/dependabot/dependabot-security-updates/about-dependabot-security-updates
- https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/configuration-options-for-the-dependabot.yml-file
- https://docs.renovatebot.com/configuration-options/#vulnerabilityalerts
- https://docs.renovatebot.com/configuration-options/#osvvulnerabilityalerts
- https://docs.renovatebot.com/key-concepts/automerge/

## Commercial fix PRs: Snyk and Mend

**Snyk** opens fix PRs and upgrade PRs, ranks issues with a priority score
that mixes severity, exploit maturity and (for some languages) reachability,
and can show breaking change notes. **Mend** (which maintains Renovate) has
SCA Reachability (successor to its older "Effective Usage Analysis") and
merge confidence data for updates. Both are closer to the goal, but they are commercial SaaS, the
scoring is not fully explained per finding, and the decision of whether a fix
is safe still rests on your CI after the PR exists.

- https://docs.snyk.io/scan-with-snyk/pull-requests/snyk-pull-or-merge-requests/create-automatic-prs-for-new-fixes-fix-prs
- https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/priority-score
- https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis
- https://docs.mend.io/platform/latest/sca-reachability
- https://docs.mend.io/legacy-sca/latest/the-effective-usage-analysis-report

## OSV and osv-scanner

**OSV** is an open schema and aggregated database (GHSA, PyPA, Go vulndb,
RustSec, Alpine, Debian and more). The API answers by package and version
(`/v1/query`, `/v1/querybatch`) and full records come from `/v1/vulns/{id}`.
Every ecosystem is also exported as
`https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip` for
offline use.

**osv-scanner** reads lockfiles, SBOMs and container images. Offline mode is
`--offline-vulnerabilities` (with `--download-offline-databases` to fetch the
zips; location from `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`). Its guided
remediation, `osv-scanner fix`, computes upgrades for npm
(`package-lock.json` with `--strategy=in-place`, `package.json` with
`--strategy=relax`) and Maven (`pom.xml`, `--strategy=override`), with
filters such as `--max-depth`, `--min-severity`, `--ignore-dev` and
`--no-introduce`. Its documentation is explicit that it rewrites manifests and
lockfiles and does not run tests: verifying the result is left to the user (a
sample script that runs `npm run test` is provided separately). Call analysis
exists for Go (through govulncheck) and Rust.

- https://google.github.io/osv.dev/api/
- https://google.github.io/osv.dev/data/#data-dumps
- https://ossf.github.io/osv-schema/
- https://google.github.io/osv-scanner/usage/offline-mode/
- https://google.github.io/osv-scanner/experimental/guided-remediation/

## Scanners: Trivy, Grype, Syft

**Trivy** scans images, filesystems, repos and IaC; it reports fixed
versions, supports `--ignore-unfixed`, and accepts VEX input (`--vex`) to
suppress not-affected findings. **Grype** matches an SBOM (usually from
**Syft**) to vulnerabilities, supports `--only-fixed` and VEX input, and Syft
emits CycloneDX and SPDX. All three find and describe; none of them changes
your project, and none verifies a fix.

- https://trivy.dev/latest/docs/
- https://trivy.dev/latest/docs/supply-chain/vex/
- https://github.com/anchore/grype
- https://github.com/anchore/syft

## Exploitability signals

- **CISA KEV**: the catalog of CVEs with evidence of exploitation in the
  wild, published as JSON at
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  (fields include `cveID`, `dateAdded`, `knownRansomwareCampaignUse`).
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- **FIRST EPSS**: daily probability that a CVE sees exploitation activity in
  the next 30 days, plus its percentile. API:
  `https://api.first.org/data/v1/epss?cve=CVE-A,CVE-B` (comma list, up to
  2000 characters). https://www.first.org/epss/ and https://api.first.org/epss/
- **CVSS 4.0** (FIRST, released November 2023) adds Attack Requirements and
  splits impact into vulnerable and subsequent systems. Scoring uses a
  macro-vector lookup table, not a closed formula like 3.1.
  https://www.first.org/cvss/v4.0/specification-document and the 3.1 formula
  at https://www.first.org/cvss/v3.1/specification-document

## VEX

- **OpenVEX** (v0.2.0): small JSON-LD documents with statements of
  `not_affected`, `affected`, `fixed` or `under_investigation`;
  `not_affected` needs a justification such as
  `vulnerable_code_not_in_execute_path`. https://github.com/openvex/spec
- **CSAF 2.0** (OASIS) has a VEX profile used by vendors for larger
  advisories. https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html
- CISA's minimum requirements for VEX:
  https://www.cisa.gov/resources-tools/resources/minimum-requirements-vulnerability-exploitability-exchange-vex

## Reachability approaches

1. **Import level**: is the package imported by first-party code at all?
   Cheap, language agnostic, catches the "dead dependency" case.
2. **Symbol level**: does code call the function the advisory names? Needs
   advisories that record symbols. Go vulndb does (`ecosystem_specific.imports[].symbols`)
   and **govulncheck** uses it with a call graph to report only reachable vulns.
   https://go.dev/blog/govulncheck and https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck
3. **Call graph / dataflow**: commercial tools (Snyk, Endor Labs, Semgrep
   Supply Chain) build call graphs for selected languages and curate
   vulnerable function lists. Precise but costly, and the curated data is the
   moat. https://semgrep.dev/docs/semgrep-supply-chain/overview

## The gap Rollguard fills

Every tool above does one or two of: find, prioritize, propose. None of the
open-source ones closes the loop:

| step | Dependabot / Renovate | osv-scanner fix | Trivy / Grype | Rollguard phase 1 |
|---|---|---|---|---|
| find (SBOM + advisories) | yes | yes | yes | yes, OSV online or offline zip |
| explain priority (KEV, EPSS, CVSS, reach, exposure) | partial | severity filter | severity | yes, in words, per finding |
| smallest version clean of all advisories | minimum per alert | yes (npm, Maven) | no | yes, patch before minor before major |
| couple upgrades that only work together | grouping by rule | relock | no | yes, from requires_dist |
| apply in isolation (worktree), one group at a time | PR per update | no | no | yes |
| run tests, container smoke check, behaviour diff | your CI, after | no | no | yes, before keeping |
| automatic rollback and smaller fallback on failure | no | no | no | yes |
| VEX for "not affected" with justification | no | no | consumes VEX | emits OpenVEX |
| auditor-ready evidence (what, why, test output) | PR text | JSON | report | Markdown + JSON |

The bet: the expensive part of remediation is not finding the CVE, it is the
engineer hour spent deciding whether the upgrade is safe and backing it out
when it is not. Rollguard automates that decision loop and writes down why.
