"""Module registry — maps module names to their class and depth profiles."""
from typing import Dict, List, Optional, Tuple, Type

from app.modules.base import BaseModule


DEPTH_PROFILES: Dict[str, Tuple[List[str], str]] = {
    "quick": (["recon"], "passive"),
    "standard": (["recon", "ports", "dast", "code"], "passive"),
    "deep": (["recon", "ports", "dast", "code"], "active"),
    "max": (["recon", "ports", "dast", "code", "sandbox", "api_test"], "active"),
}


def resolve_depth_plan(depth: str, *, include_sandbox: bool = False) -> Tuple[List[str], str]:
    """Return `(modules, scan_mode)` for a validated depth tier."""
    modules, mode = DEPTH_PROFILES.get(depth, (["recon", "ports", "dast", "code"], "passive"))
    resolved = list(modules)
    if include_sandbox and "sandbox" not in resolved:
        resolved.append("sandbox")
    return resolved, mode


class ModuleRegistry:
    """Registry of available scanner modules."""

    def __init__(self) -> None:
        self._modules: Dict[str, Type[BaseModule]] = {}

    def register(self, name: str):
        """Decorator to register a module class."""
        def decorator(cls: Type[BaseModule]):
            self._modules[name] = cls
            return cls
        return decorator

    def get(self, name: str) -> Optional[Type[BaseModule]]:
        return self._modules.get(name)

    def all_modules(self) -> Dict[str, Type[BaseModule]]:
        return dict(self._modules)

    def all_names(self):
        return list(self._modules.keys())


registry = ModuleRegistry()
register = registry.register
get = registry.get
all_modules = registry.all_modules

# Import modules to trigger registration
from app.modules import recon, ports, dast, code, api_test, sandbox  # noqa: F401, E402
