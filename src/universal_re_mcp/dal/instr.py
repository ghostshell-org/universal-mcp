"""Dynamic-instrumentation engine loader.

Prefers Kestrel (ghostshell-org's hardened, fully rebranded Frida fork —
API-identical: get_local_device / spawn / attach / create_script /
exports_sync) over stock frida when installed. Install route:
`python scripts/fetch_tools.py --tools kestrel`.

Kestrel's agent/helper binaries are resolved from CWD or PATH; fetch_tools
copies them to <site-packages>/kestrel/bin, so we prepend that to PATH
before the first use — imports then work from any working directory.
"""

from __future__ import annotations

import os
import sysconfig
from pathlib import Path
from typing import Any


def _kestrel_bin_on_path() -> None:
    p = Path(sysconfig.get_paths()["purelib"]) / "kestrel" / "bin"
    if p.is_dir():
        s = str(p)
        path = os.environ.get("PATH", "")
        if s not in path.split(os.pathsep):
            os.environ["PATH"] = s + os.pathsep + path


def load_instrumentation() -> tuple[Any, str]:
    """Return (module, engine_name) — kestrel when available, else frida."""
    try:
        _kestrel_bin_on_path()
        import kestrel  # type: ignore
        return kestrel, "kestrel"
    except Exception:
        pass
    import frida  # type: ignore
    return frida, "frida"
