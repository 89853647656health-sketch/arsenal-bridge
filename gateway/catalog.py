"""Immutable tool registrations and operation argument schemas."""

from __future__ import annotations

import os
import re
import stat
import threading
from collections.abc import Mapping
from dataclasses import dataclass

from gateway.errors import InvalidRequest
from gateway.limits import ResourceLimits

_NAME = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")
_DEFAULT_STRING = re.compile(r"^[A-Za-z0-9._@+:/=,~ ]{0,256}$")
_FLAG = re.compile(r"^--[a-z0-9-]{1,32}$")


@dataclass(frozen=True)
class PinnedExecutable:
    path: str
    device: int
    inode: int


@dataclass(frozen=True)
class PinnedDirectory:
    path: str
    device: int
    inode: int


@dataclass(frozen=True)
class FieldSpec:
    name: str
    kind: str
    required: bool = True
    pattern: str = ""
    minimum: int | None = None
    maximum: int | None = None
    choices: frozenset[str] = frozenset()
    max_length: int = 256


@dataclass(frozen=True)
class TemplatePart:
    kind: str
    value: str
    flag: str = ""


@dataclass(frozen=True)
class BoundCommand:
    argv: tuple[str, ...]
    stdin_relative_path: str | None


@dataclass(frozen=True)
class OperationSpec:
    operation_id: str
    fields: tuple[FieldSpec, ...]
    template: tuple[TemplatePart, ...]
    forbidden_combinations: tuple[frozenset[str], ...] = ()

    def bind(self, arguments: Mapping[str, object]) -> BoundCommand:
        if not isinstance(arguments, Mapping):
            raise InvalidRequest("invalid_arguments")
        specs = {field.name: field for field in self.fields}
        if set(arguments) - set(specs):
            raise InvalidRequest("invalid_arguments")
        for field in self.fields:
            if field.required and field.name not in arguments:
                raise InvalidRequest("invalid_arguments")
        for group in self.forbidden_combinations:
            if all(_truthy(arguments.get(name)) for name in group):
                raise InvalidRequest("forbidden_combination")
        rendered: dict[str, str] = {}
        stdin_path: str | None = None
        for field in self.fields:
            if field.name not in arguments:
                continue
            rendered[field.name] = _render_field(field, arguments[field.name])
            if field.kind == "workspace_file":
                stdin_path = rendered[field.name]
        argv: list[str] = []
        used_stdin = False
        for part in self.template:
            if part.kind == "literal":
                if part.value == "" or "\x00" in part.value:
                    raise InvalidRequest("invalid_template")
                argv.append(part.value)
            elif part.kind == "field":
                field = specs.get(part.value)
                if field is None or field.kind == "workspace_file" or part.value not in rendered:
                    raise InvalidRequest("invalid_template")
                argv.append(rendered[part.value])
            elif part.kind == "flag":
                if not _FLAG.fullmatch(part.flag):
                    raise InvalidRequest("invalid_template")
                if arguments.get(part.value) is True:
                    argv.append(part.flag)
            elif part.kind == "stdin":
                if part.value not in rendered or used_stdin:
                    raise InvalidRequest("invalid_template")
                used_stdin = True
                stdin_path = rendered[part.value]
            else:
                raise InvalidRequest("invalid_template")
        return BoundCommand(tuple(argv), stdin_path)


@dataclass(frozen=True)
class ToolSpec:
    tool_id: str
    version: str
    risk_class: str
    executable: PinnedExecutable
    operations: tuple[OperationSpec, ...]
    limits: ResourceLimits
    resource_scope: str
    network: str = "none"
    input_root: PinnedDirectory | None = None

    def operation(self, operation_id: str) -> OperationSpec | None:
        matches = [item for item in self.operations if item.operation_id == operation_id]
        if len(matches) != 1:
            return None
        return matches[0]


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[tuple[str, str], ToolSpec] = {}
        self._lock = threading.Lock()

    def register(self, tool: ToolSpec) -> None:
        _validate_tool(tool)
        key = (tool.tool_id, tool.version)
        with self._lock:
            if key in self._tools:
                raise InvalidRequest("already_registered")
            self._tools[key] = tool

    def resolve(self, tool_id: str) -> ToolSpec | None:
        with self._lock:
            matches = [
                tool for (registered, _), tool in self._tools.items() if registered == tool_id
            ]
        if len(matches) != 1:
            return None
        return matches[0]

    def get(self, tool_id: str, version: str) -> ToolSpec | None:
        with self._lock:
            return self._tools.get((tool_id, version))

    def __len__(self) -> int:
        with self._lock:
            return len(self._tools)


def pin_directory(path: str) -> PinnedDirectory:
    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path:
        raise InvalidRequest("invalid_workspace")
    if path != os.path.normpath(path):
        raise InvalidRequest("invalid_workspace")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as exc:
        raise InvalidRequest("invalid_workspace") from exc
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISDIR(info.st_mode):
        raise InvalidRequest("invalid_workspace")
    return PinnedDirectory(path, info.st_dev, info.st_ino)


def pin_executable(path: str) -> PinnedExecutable:
    """Pin the inode an operator registered.

    The registration path may be a symlink. It is resolved once here. Later
    launches open that regular file with ``O_NOFOLLOW`` and compare the inode.
    """

    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path:
        raise InvalidRequest("invalid_executable")
    resolved = os.path.realpath(path)
    if not os.path.isabs(resolved):
        raise InvalidRequest("invalid_executable")
    try:
        fd = os.open(resolved, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as exc:
        raise InvalidRequest("invalid_executable") from exc
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode) or not os.access(resolved, os.X_OK):
        raise InvalidRequest("invalid_executable")
    return PinnedExecutable(resolved, info.st_dev, info.st_ino)


def _validate_tool(tool: ToolSpec) -> None:
    if tool.risk_class not in {"A", "B", "C", "D"}:
        raise InvalidRequest("invalid_tool")
    if tool.network != "none":
        raise InvalidRequest("invalid_tool")
    if not tool.operations:
        raise InvalidRequest("invalid_tool")
    tool.limits.check_bounds()
    seen: set[str] = set()
    for operation in tool.operations:
        if operation.operation_id in seen:
            raise InvalidRequest("invalid_tool")
        seen.add(operation.operation_id)


def _render_field(field: FieldSpec, value: object) -> str:
    if not _NAME.fullmatch(field.name):
        raise InvalidRequest("invalid_arguments")
    if field.kind == "string":
        return _string_value(field, value)
    if field.kind == "enum":
        if not isinstance(value, str) or value not in field.choices:
            raise InvalidRequest("invalid_arguments")
        return value
    if field.kind == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            raise InvalidRequest("invalid_arguments")
        if field.minimum is not None and value < field.minimum:
            raise InvalidRequest("invalid_arguments")
        if field.maximum is not None and value > field.maximum:
            raise InvalidRequest("invalid_arguments")
        return str(value)
    if field.kind == "boolean":
        if not isinstance(value, bool):
            raise InvalidRequest("invalid_arguments")
        return "true" if value else "false"
    if field.kind == "workspace_file":
        return _workspace_value(value)
    raise InvalidRequest("invalid_arguments")


def _string_value(field: FieldSpec, value: object) -> str:
    if not isinstance(value, str):
        raise InvalidRequest("invalid_arguments")
    if len(value) > field.max_length or value.startswith("-") or "\x00" in value:
        raise InvalidRequest("invalid_arguments")
    pattern = re.compile(field.pattern) if field.pattern else _DEFAULT_STRING
    if not pattern.fullmatch(value):
        raise InvalidRequest("invalid_arguments")
    return value


def _workspace_value(value: object) -> str:
    if not isinstance(value, str) or value == "" or "\x00" in value:
        raise InvalidRequest("invalid_arguments")
    if value.startswith("/") or value.startswith("\\") or ".." in value.split("/"):
        raise InvalidRequest("invalid_arguments")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise InvalidRequest("invalid_arguments")
    return value


def _truthy(value: object) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value != ""
