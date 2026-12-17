# Feature Specification: Import names without an installed environment

**Feature Branch**: `spec/import-names-from-wheels`
**Created**: 2026-12-17
**Status**: Draft
**Input**: "On a fresh checkout the scan cannot say which names a Python package is imported under, so it answers `unknown`. Resolve the names from the package's published files, without installing anything."

## Why

The scan says a package is not imported only when it knows every name the package can be imported under (`djangorestframework` is imported as `rest_framework`). Today those names come from an installed environment inside the project or from a short built-in table. A fresh clone, a CI checkout and a first run all have neither, so the answer is `unknown`.

Measured, field trial of 2026-12-17 (20 open source projects, 508 advisories, workflow run 50046335944, counted from each project's `plan/report.md`):

| reason given for `unknown` | advisories | projects |
|---|---|---|
| import names of the package or of a dependent are not known | 92 | 6 |
| the package, or one that depends on it, is named in a run file | 253 (247 of them from one project's npm build command) | 2 |
| a driver or an entry point plugin | 2 | |
| all `unknown` | 347 | |

So this feature addresses 92 of the 347, in 6 of the 20 projects. It does not touch the 253, which are a separate question (see Out of scope). The 92 will not all become `not-imported`: with names known, each is decided on evidence and becomes `imported`, `indirect`, `not-imported` or stays `unknown` for another stated reason.

## User Scenarios & Testing

### User Story 1 - A fresh clone gets real answers (Priority: P1)

A developer clones a Python project and runs `rollguard scan .` with nothing installed. For each pinned package the scan knows the import names of that exact version and reports `imported`, `indirect` or `not-imported` with the names it searched for.

**Why this priority**: it is the whole feature.

**Independent Test**: a fixture project that pins `djangorestframework`, `pyyaml` and `pillow` and imports `rest_framework` and `yaml`, scanned with no environment and a recorded cache: the first two are `imported`, and the reason no longer says the names are not known.

**Acceptance Scenarios**:

1. **Given** a pinned version with a wheel on the index, **When** the scan runs, **Then** its import names are those of that version's wheel, and the verdict lists them.
2. **Given** a dependent whose names are needed to walk the graph, **When** the scan runs, **Then** its names are resolved the same way from the project's pin for it.
3. **Given** an installed environment in the project that holds the pinned version, **When** the scan runs, **Then** the installed metadata is used and nothing is fetched.

### User Story 2 - Offline and repeatable (Priority: P2)

A team scans with `--offline` or in an air-gapped CI job. Names resolved earlier come from the cache; a name that is not cached is `unknown` and the reason says so.

**Independent Test**: scan once online with a cache directory, then again with `--offline`: identical verdicts and no network call. Delete one cache entry: only that package returns to `unknown`.

**Acceptance Scenarios**:

1. **Given** `--offline` and a cold cache, **When** the scan runs, **Then** it completes with the same `unknown` verdicts as today.
2. **Given** the same pins and the same cache, **When** the scan runs twice, **Then** the outputs are byte for byte the same.

### User Story 3 - An index that misbehaves cannot cause a wrong answer (Priority: P3)

A package's files are missing, huge, damaged or hostile. The scan never claims `not-imported` on a guess and never stalls.

**Independent Test**: recorded responses for each case below; each yields `unknown` with its reason and the scan finishes inside the time budget.

**Acceptance Scenarios**:

1. **Given** a release with only a source archive, **When** names are resolved, **Then** the result is `unknown` (a source archive is never built or executed).
2. **Given** a wheel whose listing is damaged, larger than the size limit, or holds path entries that climb out (`../`), **When** it is read, **Then** it is skipped, nothing is written outside the cache, and the result is `unknown`.
3. **Given** a private index in the project's pip configuration, **When** names are resolved, **Then** the scan asks only the index the project already uses, sends no credentials it was not given, and never falls back to the public index for a name that may be private.

### Edge Cases

- Wheels of one version that differ by platform (a compiled module on one, pure Python on another): the names are the union over that version's wheels.
- Namespace packages (`google.protobuf`, `azure.storage.blob`): the dotted name is kept; the shared top name alone proves nothing.
- A wheel with no `top_level.txt`: names come from the first path parts in `RECORD`, as for installed metadata today.
- A version that was yanked or removed: `unknown`, with that reason.
- A package that installs only a command or only data files: no import names; it is judged by its command names, as today.
- A pin without an exact version (`>=2.0`): `unknown`; names are tied to a version.
- Rate limits or timeouts: retried as other fetches are, then `unknown`. A scan never fails because names could not be fetched.

## Requirements

### Functional Requirements

- **FR-001**: For a PyPI component with an exact version and no matching installed metadata, the scan MUST resolve import names from that version's published wheel metadata.
- **FR-002**: Name resolution MUST NOT install, build or execute anything from a package, and MUST NOT unpack files to disk outside the cache.
- **FR-003**: Names resolved this way MUST count as the complete list for that exact version only. Any failure MUST result in `unknown`, never in `not-imported`.
- **FR-004**: Every fetch MUST go through the existing cached fetcher, so `--offline`, the cache directory and recorded fixtures work unchanged.
- **FR-005**: The verdict MUST say where the names came from: installed metadata, the published wheel, or the built-in table.
- **FR-006**: The download per package MUST be bounded: read the archive listing and the two metadata files rather than the whole wheel where the index supports it, and stop at a fixed size limit otherwise. [NEEDS CLARIFICATION: measure both on the 20 trial projects before fixing the limit]
- **FR-007**: Installed metadata inside the project, when it holds the pinned version, MUST win over a fetch.
- **FR-008**: Only the index the project is configured for MUST be asked. Names of packages that come from a path, a URL or a VCS reference MUST NOT be looked up on a public index.
- **FR-009**: The scan MUST stay standard library only.
- **FR-010**: The time added to a cold scan MUST be reported in the scan summary (packages resolved, from cache, failed).

### Key Entities

- **Name record**: for one package and exact version: the import names, the source they came from, the files they were read from and their hashes, and when.
- **Resolution failure**: package, version and reason (no wheel, too large, damaged, not found, offline and not cached).

## Success Criteria

### Measurable Outcomes

- **SC-001**: Rerun of the 20 project trial on fresh checkouts: the 92 advisories whose reason was "import names are not known" fall to 10 or fewer, each of the rest with a stated resolution failure.
- **SC-002**: No advisory that was `imported` or `indirect` in run 50046335944 becomes `not-imported`.
- **SC-003**: A hand check of every advisory that newly reads `not-imported` in that rerun finds none where the code does use the package. One miss blocks the release.
- **SC-004**: Cold scan of the largest trial project adds no more than 60 seconds; a warm scan adds under 1 second.
- **SC-005**: `--offline` with a cold cache gives the same result as today on all 20 projects.

## Assumptions

- The public index serves wheel metadata for most pinned releases of common packages. The share that are source only is not known and is the first thing to measure.
- Reading the names of the wheel is as good as reading them from an install of that wheel, since an install writes the same files.
- npm needs nothing here: an npm package is required by its own name.

## Out of scope

- The 253 advisories reached only through a command named in a run file (one npm build tool and its dependency tree in this trial). Whether those should read as "used at build time" instead of `unknown` is a separate spec.
- Optional features that an imported library loads by itself (Pillow for a Django `ImageField`). Tracked in the change that makes an unimported runtime dependency `unknown`.
- A call graph. This stays an import level check.
