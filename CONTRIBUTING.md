# Contributing

Thanks for looking. Rollguard is a small, stdlib-only Python project and I want
to keep it that way: no runtime dependencies, every network call through
`rollguard/net.py`, and every decision explained in the output.

## Set up

```bash
git clone https://github.com/Saivignesh-1177/rollguard && cd rollguard
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
python -m unittest -v                          # 191 tests, no network
```

Python 3.10 or newer. Nothing to install for the tests. `apply` on the demo
targets also needs pip, npm and (for `examples/docker-base`) Docker.

## Tests and fixtures

- Tests never touch the network. They replay recorded OSV, EPSS, KEV, PyPI,
  npm and Docker Hub responses from `tests/fixtures/cache`.
- If your change makes a new request (a new endpoint, a different query
  shape), refresh the fixtures with `python scripts/record_fixtures.py` and
  commit the new cache files in the same pull request. Say in the PR that you
  re-recorded, because advisory data changes over time and some expected
  counts in the tests may move.
- New parsers, comparators or planner rules need a test with a real-world
  input. Trim it, but keep it real.

## Pull requests

- One change per pull request, with a sentence on why.
- Run `python -m unittest -v` and the offline demo plan before pushing:
  `python -m rollguard plan examples/flask-app --offline --cache tests/fixtures/cache --no-syft`.
- If output changes, update the README or docs that quote it.
- Keep explanations honest. If a heuristic can be wrong (reachability is the
  obvious one), the output has to say so.

Good starting points are labelled
[good first issue](https://github.com/Saivignesh-1177/rollguard/labels/good%20first%20issue).
Questions and ideas go in
[Discussions](https://github.com/Saivignesh-1177/rollguard/discussions).

## Licensing of contributions and sign-off

Contributions are accepted under the same licence as the repository (see [LICENSE](LICENSE)):
what you send in is licensed out on the same terms (inbound = outbound).

Every commit in a pull request opened from now on needs a `Signed-off-by` line, which certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change, or
otherwise have the right to submit it under the repository licence. Add it with `git commit -s`. To fix
commits already pushed, run `git rebase --signoff origin/main` and force-push your branch. The `dco`
check fails until every commit is signed off.

## How reports are handled

There are four issue forms: bug report, "it broke my project", feature
request and "I tried it". What happens to each:

- Every issue gets a first reply within a week, even if the reply is only
  "reproduced" or "need more detail".
- "It broke my project" comes first. A kept group that breaks something means
  verification missed it, so the fix is a test or a planner rule that would
  have caught it, plus a line in the README limits if it cannot be caught.
- Bug reports are reproduced on a trimmed manifest before any fix, and the
  trimmed manifest becomes a test.
- Feature requests are weighed against the stdlib-only rule and the roadmap.
  A no comes with the reason.
- "I tried it" reports are thanked, and anything missing they name is
  either filed as its own issue or answered in the thread.

Each decision is logged in [docs/FEEDBACK_LOG.md](docs/FEEDBACK_LOG.md): the
date, the issue, the kind of project, what was asked and what was decided.
Names are not logged unless the reporter asks to be credited.

## Security issues

Please do not open a public issue. Use private vulnerability reporting, as
described in [SECURITY.md](SECURITY.md).

## Code of Conduct

This project follows the
[Contributor Covenant, version 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).
See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
