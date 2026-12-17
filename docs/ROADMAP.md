# Roadmap

Phase 1 (this repo today) closes the loop for application dependencies and
base images: find, score, plan, apply in a worktree, verify, roll back,
report. Later phases widen what can be fixed and tighten how sure Rollguard is
that a fix is safe. Each phase keeps the same contract: no change survives
unless the project's own checks pass, and every decision is written down.

## Phase 2: configuration fixes (Kubernetes, Terraform)

- Ingest findings from tools people already run (`trivy config`, `checkov`,
  `kube-score`, `tfsec` style JSON) instead of writing another rule engine.
- Fix library of small, reviewable patches: `runAsNonRoot`, `readOnlyRootFilesystem`,
  drop capabilities, resource limits, S3 public access blocks, encryption flags.
- Verification: `terraform validate` and `terraform plan -detailed-exitcode`
  to prove the diff only touches the intended attributes; `kubectl apply
  --dry-run=server` against a kind cluster plus a rollout health check.
- Rollback: the same per-group worktree model; for clusters, `kubectl rollout undo`.

## Phase 3: OS packages inside images

- Today a base image bump is measured by rescanning the new image. Next:
  package-level fixes in the Dockerfile (`apk upgrade --no-cache <pkg>`,
  `apt-get install --only-upgrade`) when no newer base tag exists, with the
  built image (not just the base) inventoried by `syft` and rescanned.
- Distroless and Chainguard style images: switch-target suggestions with a
  smoke check, flagged as risky.
- Debian and Ubuntu: use the distro trackers' "no fix yet" and "will not fix"
  states so deferrals cite the vendor's own position.

## Phase 4: automatic pull requests

- `rollguard apply --pr`: push the `rollguard/remediate-*` branch and open a PR
  with `gh pr create --body-file report.md`, one PR per kept group or one per
  run (configurable). Rolled-back groups become a checklist in the PR body,
  with the failing test output.
- Labels from priority (P1 to P4), KEV and EPSS in the PR title for triage.
- Re-run on schedule; close PRs that a newer run supersedes.

## Phase 5: fleet mode

- A manifest of repositories, a work queue, per-repo results in one
  dashboard: open findings by priority, fixes kept, fixes rolled back and why,
  time to remediate.
- Shared cache of OSV, EPSS and KEV data so 200 repositories cost one fetch.
- Policy as code per team (allow majors, smoke settings, exposure flags).

## Phase 6: reachability with call graphs

- Python: build a call graph with `pyan`-style static analysis or by
  recording imports and calls during the test run (coverage contexts), then
  intersect with vulnerable symbols where advisories record them.
- JavaScript: entry-point tracing through `require` and ESM graphs, bundler
  metafiles (esbuild, webpack stats) to see what actually ships.
- Go: call `govulncheck -json` and trust its symbol-level answer.
- Emit VEX `not_affected` only when the call graph agrees, and say which
  method produced the claim.

## Phase 7: code changes for breaking upgrades, behind tests

- When a major upgrade fails tests, collect the failure, the changelog and
  the migration guide, and ask an LLM for the smallest code change that makes
  the tests pass (for example `from flask import Markup` to
  `from markupsafe import Markup` in the demo).
- Guard rails: the change is applied in the same worktree, must pass the full
  verification, is size-limited, never touches tests to make them pass, and
  is shown as a separate commit for human review. No network access from the
  generated code path.

## Smaller items

- CVSS 4.0 scoring with the FIRST macro-vector table.
- `poetry.lock` editing (scan already reads it; `uv.lock` is upgraded through `uv lock`).
- Maven and Gradle, Cargo, Go module bumps with `go get` and `go mod tidy`.
- CSAF VEX output next to OpenVEX.
- Signed evidence bundles (in-toto attestation) for auditors.
