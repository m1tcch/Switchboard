"""Connector registry. Platform modules register themselves in `_load()`."""

from __future__ import annotations

from ..util import SwitchboardError

REGISTRY: dict = {}


def get(platform: str):
    _load()
    try:
        return REGISTRY[platform]
    except KeyError:
        raise SwitchboardError(f"Unknown platform {platform!r}. Known: {sorted(REGISTRY)}") from None


_loaded = False


def _load() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    import importlib
    for mod in ("elastic", "sentinel"):
        try:
            importlib.import_module(f"{__name__}.{mod}")
        except ModuleNotFoundError as e:  # shortcut: tolerate connectors not built yet; remove after Task 9
            if e.name != f"{__name__}.{mod}":
                raise
