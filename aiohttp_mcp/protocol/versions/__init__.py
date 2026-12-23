"""Sends each client only the fields its protocol version defines.

A function returns the public classes (``models.py``), the same ones at every version. ``dump_for_version`` converts
them to the classes of the served version, which are in one module per version, complete and independent of the other
versions. ``tests/test_version_classes.py`` compares them with the ``schema.json`` of the version.

The classes cover what an application can put into a result. Results the server builds from its own values, such as
``InitializeResult``, need none.
"""

import logging
from collections.abc import Callable, Iterator
from types import ModuleType
from typing import Any

from pydantic import BaseModel

from .. import models
from . import v2025_03_26, v2025_06_18, v2025_11_25, v2026_07_28

logger = logging.getLogger(__name__)

VERSION_MODULES: dict[str, ModuleType] = {
    "2025-03-26": v2025_03_26,
    "2025-06-18": v2025_06_18,
    "2025-11-25": v2025_11_25,
    "2026-07-28": v2026_07_28,
}

# What a version sends for a public class it does not have
_REPLACEMENTS: dict[tuple[str, str], Callable[[Any], BaseModel]] = {
    ("2025-03-26", "ResourceLink"): v2025_03_26.link_as_text,
}


def dump_for_version(obj: BaseModel, version: str, path: str = "") -> dict[str, Any]:
    """The JSON of ``obj``, an instance of a public class, as a client at ``version`` gets it.

    Each field the version does not define is removed, and a content block it does not have is replaced. What
    ``inputSchema``, ``outputSchema`` and ``_meta`` hold is not touched. ``path`` is where the object is in the result,
    for the log.

    A subclass of a public class goes out as that class. Any other class raises ``TypeError``, and so does a public one
    the version neither has nor replaces.
    """
    return _converted(obj, version, path).model_dump(mode="json", by_alias=True, exclude_none=True)


def log_change(version: str, change: str, path: str) -> None:
    """Log what a client at ``version`` does not get: ``path`` only, since the value is the application's data."""
    logger.debug("Protocol %s: %s %s", version, change, path)


def _converted(obj: BaseModel, version: str, path: str) -> BaseModel:
    """``obj`` as an instance of its class at ``version``, or of what replaces it there.

    The models in ``obj`` are converted one by one, each by its own class: in the JSON of the whole object a blob with
    an extra ``text`` could be taken for a text. Its other fields are serialized by ``obj`` itself, so that the
    serializers of a subclass apply, and a removed field is not serialized at all.
    """
    name = next((cls.__name__ for cls in type(obj).__mro__ if cls.__module__ == models.__name__), "")
    if replacement := _REPLACEMENTS.get((version, name)):
        log_change(version, "replaced", path)
        return replacement(obj)
    target: type[BaseModel] | None = getattr(VERSION_MODULES[version], name, None)
    if target is None:
        raise TypeError(f"{type(obj).__name__} has no class at protocol version {version}")

    defined = {field.alias or key for key, field in target.model_fields.items()}
    own: set[str] = set()
    nested: dict[str, Any] = {}
    for key, sent_as, value in _set_fields(obj):
        where = f"{path}.{sent_as}" if path else sent_as
        if sent_as not in defined:
            log_change(version, "removed", where)
        elif _holds_models(value):
            nested[sent_as] = _converted_value(value, version, where)
        else:
            own.add(key)
    data = obj.model_dump(mode="json", by_alias=True, exclude_none=True, include=own)
    return target.model_validate(data | nested)


def _set_fields(obj: BaseModel) -> Iterator[tuple[str, str, Any]]:
    """Each field of ``obj`` that is not None, undeclared ones last: its name, its name in the JSON, its value."""
    for key, field in type(obj).model_fields.items():
        if (value := getattr(obj, key)) is not None:
            yield key, field.serialization_alias or key, value
    for key, value in (obj.model_extra or {}).items():
        if value is not None:
            yield key, key, value


def _holds_models(value: Any) -> bool:
    return isinstance(value, BaseModel) or (isinstance(value, list) and any(isinstance(v, BaseModel) for v in value))


def _converted_value(value: BaseModel | list[Any], version: str, path: str) -> Any:
    """A model or a list of models, converted."""
    if isinstance(value, list):
        return [_converted(item, version, f"{path}[{i}]") for i, item in enumerate(value)]
    return _converted(value, version, path)
