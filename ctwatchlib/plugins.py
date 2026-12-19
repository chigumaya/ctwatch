import importlib
import re

from .errors import ConfigError

_PLUGIN_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


def load_plugin(kind, name, required_functions):
    if not _PLUGIN_NAME_RE.match(name or ""):
        raise ConfigError(f"invalid {kind} plugin name: {name!r}")

    module_name = f"ctwatchlib.{kind}.{name.replace('-', '_')}"
    try:
        module = importlib.import_module(module_name)
    except ImportError as e:
        raise ConfigError(f"failed to load {kind} plugin {name!r}: {e}") from e

    missing = [fn for fn in required_functions if not callable(getattr(module, fn, None))]
    if missing:
        raise ConfigError(
            f"{kind} plugin {name!r} is missing required function(s): {', '.join(missing)}"
        )
    return module
