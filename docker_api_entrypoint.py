"""Prepare persistent application storage, then start the API as maskguard."""

from __future__ import annotations

import os
from pathlib import Path


APP_UID = 10001
APP_GID = 10001


def main() -> None:
    # Railway volumes are mounted root-owned. The local Compose volume uses
    # this same directory. Fix only the two explicitly dedicated state roots.
    for directory in (Path("/data"), Path("/var/lib/maskguard")):
        if directory.is_dir():
            os.chown(directory, APP_UID, APP_GID)

    os.setgroups([])
    os.setgid(APP_GID)
    os.setuid(APP_UID)
    port = os.environ.get("PORT", "8000")
    os.execvpe("uvicorn", ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", port], os.environ)


if __name__ == "__main__":
    main()
