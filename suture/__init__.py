"""Deprecated alias for the `rollguard` package (this project was called SUTURE).

`import suture` and `import suture.<module>` keep working for one release and
raise a DeprecationWarning. Import `rollguard` instead."""
import importlib
import pkgutil
import sys
import warnings

import rollguard
from rollguard import *  # noqa: F401,F403
from rollguard import __version__  # noqa: F401

warnings.warn("the 'suture' package was renamed to 'rollguard'; import rollguard instead. "
              "The old name will be removed in the next release.", DeprecationWarning, stacklevel=2)

# Make `import suture.cli` and friends resolve to the rollguard modules.
for _m in pkgutil.iter_modules(rollguard.__path__):
    if _m.name != "__main__":
        _mod = importlib.import_module(f"rollguard.{_m.name}")
        sys.modules[f"{__name__}.{_m.name}"] = _mod
        globals()[_m.name] = _mod

DEPRECATION_NOTICE = ("suture: this command was renamed to 'rollguard'. 'suture' still works for this "
                      "release and will be removed in the next one.")


def main(argv=None) -> int:
    """Entry point for the old `suture` console script."""
    print(DEPRECATION_NOTICE, file=sys.stderr)
    from rollguard.cli import main as _main
    return _main(argv)
