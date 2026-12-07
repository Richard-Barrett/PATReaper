#!/usr/bin/env python3
"""Prepare only the disposable Docker Compose lab; never generates production keys."""
from __future__ import annotations

import os
from pathlib import Path

from cpatreaper.demo import initialize

root = Path(".local")
if not root.exists():
    initialize(root)
uid = os.getuid() or 10001
gid = os.getgid() or 10001
(root / "compose.env").write_text(f"CPATREAPER_UID={uid}\nCPATREAPER_GID={gid}\n")
if os.getuid() == 0:
    for path in [root, *root.rglob("*")]:
        os.chown(path, uid, gid)
print("Lab files prepared. Run docker compose --env-file .local/compose.env up --build -d")
