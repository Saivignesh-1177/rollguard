# Security policy

## Scope

Rollguard is defensive tooling. It inventories dependencies, matches them to
public advisories, and upgrades them with verification and rollback. It
contains **no exploit code** and never attempts exploitation. "Reachable" in
its reports means a static import path exists, not that an attack was run.

## What Rollguard executes

`apply` runs commands from the project it is pointed at: the dependency
installer (pip or npm), the project's tests, the `behaviour_command` from
`rollguard.json`, and `docker build` / `docker run` for the smoke check. Treat
`rollguard apply` on a repository like running that repository's test suite:
only do it for code you trust, ideally in CI or a disposable VM. `scan`,
`plan` and `report` do not execute project code.

Network calls go only to api.osv.dev, osv-vulnerabilities.storage.googleapis.com,
api.first.org, www.cisa.gov, pypi.org, registry.npmjs.org, hub.docker.com and
endoflife.date. `--offline` makes any uncached request fail instead of
reaching the network. No project source is uploaded anywhere; only package
names and versions are sent to OSV and the registries.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this repository
(Security tab, "Report a vulnerability"). Do not open a public issue for a
security problem. I aim to acknowledge reports within 7 days.

## Supported versions

Only the latest commit on `main` is supported while the project is pre-1.0.
