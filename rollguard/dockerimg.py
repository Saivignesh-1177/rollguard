"""Operating system package inventory of a container image.

Runs the image once with `docker run --rm --network none --entrypoint sh` and
reads /etc/os-release plus the apk or dpkg database. The result is memoized
in the cache, so offline runs and tests replay a recorded inventory.
"""
from __future__ import annotations

import re
import shutil
import subprocess

from .net import Fetcher
from .sbom import Component

SCRIPT = ("cat /etc/os-release; echo __ROLLGUARD__; "
          "cat /lib/apk/db/installed 2>/dev/null || cat /var/lib/dpkg/status 2>/dev/null")


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                              timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _run_inventory(image: str) -> dict:
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", image, "-c", SCRIPT],
                       capture_output=True, text=True, timeout=600, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError(f"docker run {image} failed: {r.stderr.strip()[:300]}")
    return parse_inventory(r.stdout)


def parse_inventory(text: str) -> dict:
    os_release, _, db = text.partition("__ROLLGUARD__")
    osr = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', os_release, re.M))
    os_id, ver = osr.get("ID", ""), osr.get("VERSION_ID", "")
    pkgs: dict[str, str] = {}
    if os_id == "alpine":
        eco = "Alpine:v" + ".".join(ver.split(".")[:2])
        for block in db.strip().split("\n\n"):
            f = dict(line.split(":", 1) for line in block.splitlines() if len(line) > 2 and line[1] == ":")
            if "P" in f and "V" in f:
                pkgs[f.get("o", f["P"]).strip()] = f["V"].strip()
    elif os_id == "debian":
        eco = "Debian:" + ver.split(".")[0]
        for block in db.strip().split("\n\n"):
            f = dict(re.findall(r"^([\w-]+): (.*)$", block, re.M))
            if "Package" not in f or "Version" not in f or "installed" not in f.get("Status", "installed"):
                continue
            src = f.get("Source", f["Package"])
            m = re.match(r"^(\S+)(?: \(([^)]+)\))?", src)
            pkgs[m.group(1)] = m.group(2) or f["Version"]
    else:
        eco = ""
    return {"os": os_id, "version_id": ver, "ecosystem": eco, "pretty": osr.get("PRETTY_NAME", ""),
            "packages": dict(sorted(pkgs.items()))}


def image_ref(c: Component) -> str:
    repo = c.name[len("library/"):] if c.name.startswith("library/") else c.name
    return f"{repo}{c.version}" if c.version.startswith("@") else f"{repo}:{c.version}"


def os_components(fetcher: Fetcher, base: Component) -> tuple[list[Component], dict]:
    ref = image_ref(base)
    inv = fetcher.memo(f"docker-inventory {ref}", lambda: _run_inventory(ref))
    if not inv.get("ecosystem"):
        return [], inv
    comps = [Component(name=n, version=v, ecosystem=inv["ecosystem"], source=base.source, direct=False,
                       kind="os-package", image=ref, parents=[ref])
             for n, v in inv["packages"].items()]
    return comps, inv
