"""Safe, bounded, multi-document YAML loading."""

from pathlib import Path
from typing import Any

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode

from stackvigia.discovery import DiagnosticSeverity, FileKind
from stackvigia.parsing.kubernetes import recognize_kubernetes_document
from stackvigia.parsing.models import (
    FileParseResult,
    ParseDiagnostic,
    ParseDiagnosticCode,
    ParseLimits,
    YamlDocument,
)


class _YamlFailure(Exception):
    """Internal failure whose message is safe to expose."""

    def __init__(
        self,
        code: ParseDiagnosticCode,
        message: str,
        mark: yaml.error.Mark | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.mark = mark


class _LimitedSafeLoader(yaml.SafeLoader):
    """SafeLoader with duplicate-key, feature, and resource restrictions."""

    def __init__(self, stream: str, limits: ParseLimits) -> None:
        super().__init__(stream)
        self._limits = limits
        self._node_count = 0
        self._depth = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(AliasEvent):
            event = self.peek_event()
            raise _YamlFailure(
                ParseDiagnosticCode.YAML_ALIAS_NOT_SUPPORTED,
                "YAML aliases are not supported.",
                event.start_mark,
            )

        self._depth += 1
        try:
            if self._depth > self._limits.max_yaml_depth:
                raise _YamlFailure(
                    ParseDiagnosticCode.YAML_LIMIT_EXCEEDED,
                    "YAML nesting depth limit exceeded.",
                    self.peek_event().start_mark,
                )
            self._node_count += 1
            if self._node_count > self._limits.max_yaml_nodes:
                raise _YamlFailure(
                    ParseDiagnosticCode.YAML_LIMIT_EXCEEDED,
                    "YAML node count limit exceeded.",
                    self.peek_event().start_mark,
                )
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(
        self, node: MappingNode, deep: bool = False
    ) -> dict[Any, Any]:
        seen: dict[Any, Any] = {}
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise _YamlFailure(
                    ParseDiagnosticCode.YAML_MERGE_KEY_NOT_SUPPORTED,
                    "YAML merge keys are not supported.",
                    key_node.start_mark,
                )

            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
            except TypeError as error:
                raise _YamlFailure(
                    ParseDiagnosticCode.INVALID_YAML,
                    "YAML mapping keys must be hashable.",
                    key_node.start_mark,
                ) from error
            if duplicate:
                raise _YamlFailure(
                    ParseDiagnosticCode.DUPLICATE_YAML_KEY,
                    "Duplicate YAML mapping key.",
                    key_node.start_mark,
                )
            seen[key] = key_node

        return super().construct_mapping(node, deep=deep)


def parse_yaml(path: Path, text: str, limits: ParseLimits) -> FileParseResult:
    """Load a complete YAML stream and recognize conservative K8s candidates."""

    loader: _LimitedSafeLoader | None = None
    documents: list[YamlDocument] = []
    diagnostics: list[ParseDiagnostic] = []
    document_index = 0
    try:
        loader = _LimitedSafeLoader(text, limits)
        while loader.check_data():
            document_index += 1
            if document_index > limits.max_yaml_documents:
                raise _YamlFailure(
                    ParseDiagnosticCode.YAML_LIMIT_EXCEEDED,
                    "YAML document count limit exceeded.",
                )
            value = loader.get_data()
            if value is None:
                continue
            resource, diagnostic = recognize_kubernetes_document(
                path, document_index, value
            )
            documents.append(
                YamlDocument(index=document_index, value=value, resource=resource)
            )
            if diagnostic is not None:
                diagnostics.append(diagnostic)
    except _YamlFailure as error:
        return _failed_yaml_result(
            path,
            error.code,
            error.message,
            document_index,
            _mark_location(error.mark),
        )
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        return _failed_yaml_result(
            path,
            ParseDiagnosticCode.INVALID_YAML,
            "Invalid or unsupported YAML syntax or construction.",
            document_index,
            _mark_location(mark),
        )
    except (MemoryError, RecursionError):
        return _failed_yaml_result(
            path,
            ParseDiagnosticCode.YAML_LIMIT_EXCEEDED,
            "YAML parser resource capacity exceeded.",
            document_index,
            (None, None),
        )
    except Exception:
        return _failed_yaml_result(
            path,
            ParseDiagnosticCode.INVALID_YAML,
            "Invalid or unsupported YAML syntax or construction.",
            document_index,
            (None, None),
        )
    finally:
        if loader is not None:
            loader.dispose()

    return FileParseResult(
        path=path,
        kind=FileKind.YAML_CANDIDATE,
        succeeded=True,
        yaml_documents=tuple(documents),
        diagnostics=tuple(diagnostics),
    )


def _mark_location(mark: yaml.error.Mark | None) -> tuple[int | None, int | None]:
    if mark is None:
        return None, None
    return mark.line + 1, mark.column + 1


def _failed_yaml_result(
    path: Path,
    code: ParseDiagnosticCode,
    message: str,
    document: int,
    location: tuple[int | None, int | None],
) -> FileParseResult:
    line, column = location
    return FileParseResult(
        path=path,
        kind=FileKind.YAML_CANDIDATE,
        succeeded=False,
        diagnostics=(
            ParseDiagnostic(
                code=code,
                severity=DiagnosticSeverity.WARNING,
                path=path,
                message=message,
                document=document or None,
                line=line,
                column=column,
            ),
        ),
    )
