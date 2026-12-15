"""Per-target JSON state store. Each phase writes <outdir>/<domain>/NN_<phase>.json
atomically, and a manifest.json tracks which phases completed (for --resume)."""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SAFE = re.compile(r"[^a-zA-Z0-9._-]")


def safe_name(s: str) -> str:
    # SECURITY: the domain is user input and becomes a directory name; strip path separators/".."
    # to prevent path traversal outside the output directory.
    s = _SAFE.sub("_", s).strip(".")
    return s or "target"


class StateStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.root / "manifest.json"
        self.manifest: dict[str, Any] = self._read(self.manifest_path) or {"phases": {}}

    @staticmethod
    def _read(p: Path) -> Any:
        if not p.is_file():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _write_atomic(self, p: Path, data: Any) -> None:
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, default=str, ensure_ascii=False)
            os.replace(tmp, p)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def phase_path(self, index: int, name: str) -> Path:
        return self.root / f"{index:02d}_{name}.json"

    def done(self, name: str) -> bool:
        info = self.manifest["phases"].get(name)
        return bool(info and info.get("status") == "done" and Path(info["file"]).is_file())

    def save(self, index: int, name: str, data: dict[str, Any], elapsed: float) -> Path:
        p = self.phase_path(index, name)
        self._write_atomic(p, data)
        self.manifest["phases"][name] = {
            "status": "done", "file": str(p), "elapsed": round(elapsed, 2),
            "finished": datetime.now(timezone.utc).isoformat(),
        }
        self._write_atomic(self.manifest_path, self.manifest)
        return p

    def mark_failed(self, name: str, error: str) -> None:
        self.manifest["phases"][name] = {"status": "failed", "error": error, "file": ""}
        self._write_atomic(self.manifest_path, self.manifest)

    def load(self, name: str) -> dict[str, Any] | None:
        info = self.manifest["phases"].get(name)
        if info and info.get("file"):
            return self._read(Path(info["file"]))
        # Fallback: find by filename pattern (manifest missing or moved directory)
        for p in sorted(self.root.glob(f"*_{name}.json")):
            return self._read(p)
        return None

    def set_meta(self, **kw: Any) -> None:
        self.manifest.setdefault("meta", {}).update(kw)
        self._write_atomic(self.manifest_path, self.manifest)

    @property
    def meta(self) -> dict[str, Any]:
        return self.manifest.get("meta", {})
