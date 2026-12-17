# Feature Specification: Say when a package runs only at build time

**Feature Branch**: `spec/import-names-from-wheels` (specs live together; the build gets its own branch)
**Created**: 2026-12-17
**Status**: Draft
**Input**: "A build tool named in an npm script pulls its whole dependency tree into `unknown`. Treat build-only tools as build time: their tree is not runtime reach unless the code that ships shows it."

## Why

When a `package.json` script runs a tool (`react-scripts build`, `webpack`, `vite build`), the scan cannot show the tool or anything it depends on unused, so each gets `unknown`. That is safe, but it tells the reader nothing, and it is the largest single source of `unknown`.

Measured, field trial of 2026-12-17 (20 open source projects, 508 advisories, workflow run 50046335944, counted from each project's `plan/report.md`):

| reason given for `unknown` | advisories | projects |
|---|---|---|
| the package, or one that depends on it, is named in a run file | 253 | 2 |
| of those: one npm build command and its tree (django-allauth, `examples/react-spa/frontend/package.json`) | 247 | 1 |
| import names of the package or of a dependent are not known (spec 002) | 92 | 6 |
| a driver or an entry point plugin | 2 | |
| all `unknown` | 347 | |

The packages behind the 247 are the tree of a bundler and its dev server: node-forge 29, brace-expansion 24, js-yaml 20, minimatch 14, websocket-driver 10, postcss 9, cross-spawn 9, semver 8, and others. None of them is in the code a browser or a server runs. All of them run on a developer's machine or a CI runner during the build.

Two things this feature is not:

- It is not a way to mark those advisories `not_affected`. A vulnerable package that runs during the build is a risk to the build machine and to what the build produces. The status stays actionable.
- It does not reduce the number of open advisories. It replaces "we could not tell" with "runs at build time, on the build machine, not in the shipped code", which changes the priority and the VEX wording, and lets a reader filter.

## User Scenarios & Testing

### User Story 1 - The report says where a package runs (Priority: P1)

A developer scans a project with a front end. Packages reached only through a tool run by a build, lint, test or dev-server script are reported as `build-time`, with the script and the tool named, instead of `unknown`.

**Why this priority**: it is the feature; the rest refines it.

**Independent Test**: a fixture with `"scripts": {"build": "webpack"}`, a version 3 lock in which `webpack` depends on `terser`, source that imports `react` only: `react` is `imported`, `webpack` and `terser` are `build-time` naming the `build` script, and neither is `not-imported`.

**Acceptance Scenarios**:

1. **Given** a package that first-party source imports and a build tool also depends on, **When** the scan runs, **Then** it is `imported`. Runtime evidence always wins.
2. **Given** a package reached only through a tool named in `scripts.build`, **When** the scan runs, **Then** it is `build-time` and the reason names the script, the tool and the path through the lock.
3. **Given** a tool named in a script that starts the product (`"start": "node server.js"`, `pm2`, `next start`), **When** the scan runs, **Then** it and its tree stay `unknown`, as today. Only scripts known to build, lint, test or serve a dev build qualify.
4. **Given** a script the scan cannot classify, **When** the scan runs, **Then** the result is `unknown`, as today.

### User Story 2 - Priority, plan and VEX follow the label (Priority: P2)

A security lead reads the report. Build-time findings are ranked below runtime ones of the same severity, still planned and upgraded like any reachable package, and the OpenVEX statement says where the package runs.

**Independent Test**: the same advisory on a runtime and on a build-time package: the runtime one scores higher; both get an upgrade in the plan; the VEX file has no `not_affected` for the build-time one.

**Acceptance Scenarios**:

1. **Given** a build-time finding whose fix is a major upgrade, **When** the plan is made, **Then** it is planned (not deferred as unimported) and judged by install, build and tests like any other group.
2. **Given** a build-time finding left open, **When** VEX is written, **Then** the status is `affected` or `under_investigation` as today, with a note: runs during the build, not shipped.
3. **Given** a known exploited advisory on a build-time package, **When** it is ranked, **Then** the known-exploited weight still applies in full.

### User Story 3 - The shipped bundle can overrule the label (Priority: P3, later)

Bundlers copy code into what ships. Where a build output and its module list exist (a source map, a stats file), a build-time package found in it is reported as shipped.

**Why this priority**: it closes the one case where "build-time" understates the risk, but it needs a build to have run and is different for each bundler. The first two stories are useful without it because they never lower a finding below actionable.

**Independent Test**: a fixture with a source map listing `node_modules/lodash/`: `lodash` reads as shipped even though only the bundler depends on it.

### Edge Cases

- A package in both `dependencies` and a build tool's tree: `dependencies` alone does not prove runtime use; the import evidence decides, and without it the result is `unknown`, not `build-time`.
- A `postinstall` or `prepare` script: it runs on every install, including in production images. Tools named there stay `unknown`.
- Server-side rendering frameworks where the build tool is also the server (`next`, `nuxt`, `remix`): never `build-time`.
- A build tool invoked from a Makefile, a Dockerfile `RUN` line or a CI file instead of `package.json`: first version reads `package.json` scripts only; the rest stay `unknown`.
- Workspaces and nested front ends (`examples/react-spa/frontend`): judged per `package.json` and its own lock.
- Python has the same shape (a build backend, a linter in a Makefile). Out of the first version; the label and the report must not assume npm.

## Requirements

### Functional Requirements

- **FR-001**: The scan MUST have a reach status `build-time`, distinct from `unknown` and from `not-imported`.
- **FR-002**: `build-time` MUST be given only when every path to the package runs through a tool named in a script that is classified as build, lint, test or dev server, and no runtime evidence exists.
- **FR-003**: The classification of scripts and tools MUST be a fixed, documented list in the code, with a test per entry. A script or tool not on the list MUST result in `unknown`.
- **FR-004**: `build-time` MUST count as reachable when planning and MUST NOT produce `not_affected` in OpenVEX.
- **FR-005**: The reason MUST name the script, the tool and the dependency path, so a reader can check it by hand.
- **FR-006**: The summary line of scan and report MUST count `build-time` separately.
- **FR-007**: A project MUST be able to turn the label off in `rollguard.json`, which restores `unknown`.
- **FR-008**: Existing statuses and their meaning MUST NOT change for any package that does not qualify.

### Key Entities

- **Build script**: a `package.json` script whose name or command is on the list (`build`, `lint`, `test`, `dev`, `storybook` and the tools they run).
- **Build tool**: a package whose command such a script runs.
- **Build-time reach**: package, script, tool, path through the lock.

## Success Criteria

### Measurable Outcomes

- **SC-001**: Rerun of the 20 project trial: at least 200 of the 247 advisories named above read `build-time`, each with script, tool and path.
- **SC-002**: No advisory that was `imported` or `indirect` in run 50046335944 changes status, and the count of `not-imported` does not rise.
- **SC-003**: A hand check of 20 `build-time` advisories from the rerun: 20 of 20 are not required by the shipped application code.
- **SC-004**: The scan of the largest trial project takes no more than 5 percent longer.

## Assumptions

- The share of real projects with a front end build is higher than 1 in 20; the trial set is mostly Python libraries. The number is not known.
- A cheaper lever exists for this one trial project: the tree sits under `examples/`, which a scan scope can leave out today. That is a scope decision for the project owner and does not replace this feature for projects whose product has a front end.

## Out of scope

- Reading bundles for every bundler (User Story 3 covers source maps and stats files only, later).
- Build tools outside `package.json` scripts.
- A lower severity for build-time advisories. Severity is the advisory's; only the reach part of the score changes.
