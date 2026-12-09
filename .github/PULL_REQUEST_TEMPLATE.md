## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## How I checked it

- [ ] `python -m unittest -v` passes (no network)
- [ ] `python -m rollguard plan examples/flask-app --offline --cache tests/fixtures/cache --no-syft` still runs
- [ ] Re-recorded fixtures with `scripts/record_fixtures.py` (only if new requests were added)
- [ ] README or docs updated where they quote changed output

## Anything a reviewer should look at closely
