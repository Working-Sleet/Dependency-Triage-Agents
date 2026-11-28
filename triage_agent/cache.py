"""A tiny JSON file cache for HTTP responses (OSV, npm, PyPI), kept in .cache/ by default."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

DEFAULT_TTL = 24 * 3600  # advisories change; a day old is fresh enough for triage


class Cache:
    def __init__(self, root: Path | str | None, ttl: float = DEFAULT_TTL):
        self.root = Path(root) if root else None
        self.ttl = ttl

    def _path(self, ns: str, key: str) -> Path:
        digest = hashlib.sha256(key.encode()).hexdigest()[:24]
        return self.root / ns / f"{digest}.json"

    def get(self, ns: str, key: str):
        if not self.root:
            return None
        p = self._path(ns, key)
        try:
            if time.time() - p.stat().st_mtime > self.ttl:
                return None
            return json.loads(p.read_text(encoding="utf-8"))["value"]
        except (OSError, ValueError, KeyError):
            return None

    def set(self, ns: str, key: str, value) -> None:
        if not self.root:
            return
        p = self._path(ns, key)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"key": key, "value": value}), encoding="utf-8")
        except OSError:
            pass  # a read-only disk shouldn't stop the scan


NO_CACHE = Cache(None)
