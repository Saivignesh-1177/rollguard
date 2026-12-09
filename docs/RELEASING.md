# Releasing

Nothing here runs automatically. Each step is done by hand by the maintainer.

## Version tag

1. Bump `version` in `pyproject.toml` and `__version__` in `rollguard/__init__.py`.
2. Merge to `main`, then tag that commit `vX.Y.Z` and push the tag.
3. Create a GitHub release from the tag. Users of the action should pin the
   release's full commit SHA, with the tag as a comment, as the example
   workflows show.

A moving major tag (`v0`) is common for actions, but Rollguard does not publish
one: a SHA pin is what the examples ask for.

## GitHub Marketplace listing

From "Publishing actions in GitHub Marketplace" on docs.github.com
(https://docs.github.com/en/actions/sharing-automations/creating-actions/publishing-actions-in-github-marketplace),
checked 2026-12-08:

- The repository is public and has a single `action.yml` at the root. This
  one does; other files in the repository are allowed.
- The action `name` must be unique on the Marketplace and must not match a
  GitHub user, organization, Marketplace category or reserved GitHub feature
  name. Ours is `Rollguard dependency remediation`; check the Marketplace search
  before the first listing.
- The metadata syntax page
  (https://docs.github.com/en/actions/sharing-automations/creating-actions/metadata-syntax-for-github-actions)
  requires `name`, `description` and `runs`; `branding` (icon from the
  Feather set, color) is optional and used on the listing. `action.yml` sets
  all of them (`shield`, `blue`).
- The listing is created from a release: draft a release, tick "Publish this
  Action to the GitHub Marketplace", pick a primary category (Security fits),
  give a tag and title.
- The account needs two-factor authentication and must accept the GitHub
  Marketplace Developer Agreement.
- GitHub does not review listings that meet these rules; they go live at once.
  The README is what the listing shows, so it should open with what the action
  does and the permissions it needs.

## PyPI (not done; optional)

What publishing would take:

- The name: `https://pypi.org/pypi/rollguard/json` returned 404 on 2026-12-09,
  so `rollguard` looked free. PyPI can still refuse a name that is too close to
  an existing one; register it on TestPyPI first to find out.
- A PyPI account with 2FA, and a Trusted Publisher entry on PyPI that names
  this repository, a release workflow file and an environment (for example
  `pypi`), so no API token is stored in the repository.
- A release workflow triggered on a published release that builds the sdist
  and wheel with `python -m build`, then uploads with
  `pypa/gh-action-pypi-publish` pinned by SHA, in a job with `id-token: write`
  and the `pypi` environment (with required reviewers, so a person approves
  each upload).
- A dry run against TestPyPI first.
