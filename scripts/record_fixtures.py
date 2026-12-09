"""Record the offline test fixtures from the live APIs.

Runs scan + plan for each demo under examples/ with an empty cache directory,
online, so every response the tests need is captured under
tests/fixtures/cache. The CISA KEV feed is trimmed to the CVEs the demos
actually hit (plus catalog metadata) to keep the repo small.

    python scripts/record_fixtures.py

Needs network, and Docker for the base image inventory.
"""
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from rollguard import config, plan  # noqa: E402
from rollguard.intel import KEV_URL  # noqa: E402
from rollguard.net import Fetcher, cache_key  # noqa: E402
from rollguard.scan import run_scan  # noqa: E402

CACHE = ROOT / "tests" / "fixtures" / "cache"


def main() -> None:
    if CACHE.exists():
        shutil.rmtree(CACHE)
    f = Fetcher(CACHE)
    cves = set()
    for name in ("flask-app", "express-app", "docker-base"):
        root = ROOT / "examples" / name
        cfg = config.load(root)
        res = run_scan(root, cfg, f, use_syft=False)
        plan.build_plan(res, f)
        cves |= {c for x in res.findings for c in x.cves}
        print(f"{name}: {len(res.components)} components, {len(res.findings)} findings")
    kev_file = CACHE / "http" / cache_key("GET", KEV_URL)[:2] / f"{cache_key('GET', KEV_URL)}.json"
    doc = json.loads(kev_file.read_text(encoding="utf-8"))
    body = doc["body"]
    body["vulnerabilities"] = [v for v in body["vulnerabilities"] if v["cveID"] in cves]
    body["note"] = "trimmed by scripts/record_fixtures.py to the CVEs the demos hit"
    kev_file.write_text(json.dumps(doc, sort_keys=True, indent=1), encoding="utf-8")
    files = list(CACHE.rglob("*.json"))
    print(f"{len(files)} cached responses, {sum(p.stat().st_size for p in files) // 1024} KiB")


if __name__ == "__main__":
    main()
