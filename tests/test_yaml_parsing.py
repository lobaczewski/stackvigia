"""Tests for safe multi-document YAML parsing and resource limits."""

import os
from pathlib import Path

import pytest

from stackvigia.parsing.models import (
    DEFAULT_PARSE_LIMITS,
    ParseDiagnosticCode,
    ParseLimits,
)
from stackvigia.parsing.yaml import parse_yaml

FIXTURES = Path(__file__).parent / "fixtures" / "yaml"


def _load(name: str):
    path = FIXTURES / name
    return parse_yaml(path, path.read_text(encoding="utf-8"), DEFAULT_PARSE_LIMITS)


def test_default_limits_match_approved_contract() -> None:
    assert DEFAULT_PARSE_LIMITS.max_file_bytes == 1024 * 1024
    assert DEFAULT_PARSE_LIMITS.max_yaml_documents == 100
    assert DEFAULT_PARSE_LIMITS.max_yaml_nodes == 100_000
    assert DEFAULT_PARSE_LIMITS.max_yaml_depth == 100


def test_unrelated_yaml_is_valid_without_kubernetes_resources() -> None:
    result = _load("unrelated.yaml")

    assert result.succeeded
    assert len(result.yaml_documents) == 1
    assert result.resources == ()
    assert result.diagnostics == ()


def test_empty_documents_are_ignored_without_renumbering_real_documents() -> None:
    result = parse_yaml(
        Path("empty-documents.yaml"),
        "---\n---\napiVersion: v1\nkind: ConfigMap\n---\n",
        DEFAULT_PARSE_LIMITS,
    )

    assert result.succeeded
    assert len(result.yaml_documents) == 1
    assert result.yaml_documents[0].index == 2
    assert result.yaml_documents[0].resource is not None
    assert result.yaml_documents[0].resource.document == 2


def test_completely_empty_yaml_succeeds() -> None:
    result = parse_yaml(Path("empty.yaml"), "", DEFAULT_PARSE_LIMITS)

    assert result.succeeded
    assert result.yaml_documents == ()
    assert result.diagnostics == ()


def test_yaml_aliases_have_dedicated_diagnostic() -> None:
    result = _load("aliases.yaml")

    assert not result.succeeded
    assert result.yaml_documents == ()
    assert result.diagnostics[0].code is ParseDiagnosticCode.YAML_ALIAS_NOT_SUPPORTED
    assert "alias" in result.diagnostics[0].message.lower()


def test_yaml_merge_keys_have_dedicated_diagnostic() -> None:
    result = _load("merge.yaml")

    assert not result.succeeded
    assert (
        result.diagnostics[0].code is ParseDiagnosticCode.YAML_MERGE_KEY_NOT_SUPPORTED
    )
    assert "merge" in result.diagnostics[0].message.lower()


def test_duplicate_yaml_keys_are_rejected_without_exposing_values() -> None:
    result = _load("duplicate.yaml")

    assert not result.succeeded
    assert result.yaml_documents == ()
    diagnostic = result.diagnostics[0]
    assert diagnostic.code is ParseDiagnosticCode.DUPLICATE_YAML_KEY
    assert diagnostic.line == 5
    rendered = str(result.diagnostics)
    assert "duplicate-name" not in rendered
    assert "synthetic-duplicate-sensitive-value" not in rendered


def test_malformed_second_document_discards_valid_prefix_and_hides_source() -> None:
    result = _load("malformed.yaml")

    assert not result.succeeded
    assert result.yaml_documents == ()
    assert result.resources == ()
    diagnostic = result.diagnostics[0]
    assert diagnostic.code is ParseDiagnosticCode.INVALID_YAML
    assert diagnostic.document == 2
    rendered = str(result.diagnostics)
    assert "synthetic-yaml-sensitive-value" not in rendered
    assert "unterminated" not in rendered


@pytest.mark.parametrize("character", ["\x00", "\x01"])
def test_prohibited_yaml_characters_fail_during_loader_initialization(
    character: str,
) -> None:
    result = parse_yaml(
        Path("control-character.yaml"),
        f"password: synthetic-control-sensitive-value\ninvalid: {character}\n",
        DEFAULT_PARSE_LIMITS,
    )

    assert not result.succeeded
    assert result.yaml_documents == ()
    assert result.diagnostics[0].code is ParseDiagnosticCode.INVALID_YAML
    rendered = str(result.diagnostics)
    assert "synthetic-control-sensitive-value" not in rendered
    assert "password" not in rendered
    assert "unacceptable character" not in rendered
    assert "special characters" not in rendered


def test_unsafe_python_tag_is_rejected_without_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(os, "system", lambda command: calls.append(command))

    result = parse_yaml(
        Path("unsafe.yaml"),
        '!!python/object/apply:os.system ["must-not-execute"]\n',
        DEFAULT_PARSE_LIMITS,
    )

    assert not result.succeeded
    assert result.diagnostics[0].code is ParseDiagnosticCode.INVALID_YAML
    assert calls == []


@pytest.mark.parametrize(
    ("text", "limits", "document"),
    [
        (
            "---\na: 1\n---\nb: 2\n",
            ParseLimits(max_yaml_documents=1),
            2,
        ),
        ("a: [1, 2]\n", ParseLimits(max_yaml_nodes=2), 1),
        ("a: {b: c}\n", ParseLimits(max_yaml_depth=2), 1),
    ],
)
def test_yaml_resource_limits(text: str, limits: ParseLimits, document: int) -> None:
    result = parse_yaml(Path("limited.yaml"), text, limits)

    assert not result.succeeded
    assert result.yaml_documents == ()
    assert result.diagnostics[0].code is ParseDiagnosticCode.YAML_LIMIT_EXCEEDED
    assert result.diagnostics[0].document == document


@pytest.mark.parametrize(
    "field",
    ["max_file_bytes", "max_yaml_documents", "max_yaml_nodes", "max_yaml_depth"],
)
def test_parse_limits_must_be_positive(field: str) -> None:
    with pytest.raises(ValueError, match="greater than zero"):
        ParseLimits(**{field: 0})
