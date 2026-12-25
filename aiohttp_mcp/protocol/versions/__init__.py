"""Sends each client only the fields its protocol version defines.

A function returns the public classes (``models.py``), the same ones at every version. ``dump_for_version`` converts
them to the classes of the served version, which are in one module per version, complete and independent of the other
versions. ``tests/test_version_classes.py`` compares them with the ``schema.json`` of the version.

The classes cover what an application can put into a result. Results the server builds from its own values, such as
``InitializeResult``, need none.
"""

import logging
from collections.abc import Iterator
from types import ModuleType
from typing import Any

from pydantic import BaseModel, TypeAdapter

from ..models import (
    AudioContent,
    BlobResourceContents,
    EmbeddedResource,
    GetPromptResult,
    ImageContent,
    Implementation,
    Prompt,
    Resource,
    ResourceLink,
    ResourceTemplate,
    TextContent,
    TextResourceContents,
    Tool,
)
from . import v2025_03_26, v2025_06_18, v2025_11_25, v2026_07_28

logger = logging.getLogger(__name__)

VERSION_MODULES: dict[str, ModuleType] = {
    "2025-03-26": v2025_03_26,
    "2025-06-18": v2025_06_18,
    "2025-11-25": v2025_11_25,
    "2026-07-28": v2026_07_28,
}

# The public classes a result is made of, and the name of the class or union they convert to in a version's module. A
# content block converts through the union, which also replaces a block the version does not have
_TARGETS: dict[type, str] = {
    Tool: "Tool",
    Prompt: "Prompt",
    Resource: "Resource",
    ResourceTemplate: "ResourceTemplate",
    TextContent: "ContentBlock",
    ImageContent: "ContentBlock",
    AudioContent: "ContentBlock",
    EmbeddedResource: "ContentBlock",
    ResourceLink: "ContentBlock",
    TextResourceContents: "TextResourceContents",
    BlobResourceContents: "BlobResourceContents",
    GetPromptResult: "GetPromptResult",
    Implementation: "Implementation",
}

_ADAPTERS: dict[str, dict[str, TypeAdapter[Any]]] = {
    version: {name: TypeAdapter(getattr(module, name)) for name in set(_TARGETS.values())}
    for version, module in VERSION_MODULES.items()
}


def dump_for_version(obj: BaseModel, version: str, path: str = "") -> dict[str, Any]:
    """The JSON of ``obj``, an instance of a public class, as a client at ``version`` gets it.

    Each field the version does not define is removed, and a content block it does not have is replaced. What
    ``inputSchema``, ``outputSchema`` and ``_meta`` hold is not touched. ``path`` is where the object is in the result,
    for the log.

    The object serializes itself first, so the serializers and exclusions of an application's subclass apply. A nested
    object goes out by the class its field declares, as in any pydantic model. ``serialize_as_any`` and
    ``polymorphic_serialization`` would change that, but also for the application's own models in ``_meta``, whose
    undeclared fields would reach the client.

    The JSON then says what each nested model is: a block by its ``type``, embedded contents by ``text`` or ``blob``, as
    the public classes take no undeclared field.

    A class of ``_TARGETS`` stands for its subclasses, whose own fields no version defines. Any other class raises
    ``TypeError``.
    """
    target = next((_TARGETS[cls] for cls in type(obj).__mro__ if cls in _TARGETS), None)
    if target is None:
        raise TypeError(f"{type(obj).__name__} has no class at protocol version {version}")
    adapter = _ADAPTERS[version][target]
    full = obj.model_dump(mode="json", by_alias=True, exclude_none=True)
    dumped: dict[str, Any] = adapter.dump_python(
        adapter.validate_python(full), mode="json", by_alias=True, exclude_none=True
    )
    if logger.isEnabledFor(logging.DEBUG):
        for change, where in _changes(full, dumped, path):
            log_change(version, change, where)
    return dumped


def log_change(version: str, change: str, path: str) -> None:
    """Log what a client at ``version`` does not get: ``path`` only, since the value is the application's data."""
    logger.debug("Protocol %s: %s %s", version, change, path)


def _changes(full: Any, dumped: Any, path: str) -> Iterator[tuple[str, str]]:
    """Each field of ``full`` that ``dumped`` does not have, as ``("removed", path)``, and each block another one
    stands for, as ``("replaced", path)``."""
    if isinstance(full, list):
        for index, (item, dumped_item) in enumerate(zip(full, dumped, strict=True)):
            yield from _changes(item, dumped_item, f"{path}[{index}]")
    elif isinstance(full, dict):
        # The one replacement there is: a link as text, where the version has no links
        if full.get("type") == "resource_link" and dumped.get("type") == "text":
            yield "replaced", path
            return
        for name, value in full.items():
            where = f"{path}.{name}" if path else str(name)
            if name in dumped:
                yield from _changes(value, dumped[name], where)
            else:
                yield "removed", where
