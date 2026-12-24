"""Offline tests of the SARIF schema fixture helper.

The network is replaced by a fake HTTPS handler inside the real opener, and
the content is synthetic with a matching pinned hash.
"""

import email.message
import hashlib
import io
import os
import ssl
import urllib.request
import urllib.response
from pathlib import Path

import pytest

from test_packaging import ROOT, _load_script, check_dist, validate_sarif

fetch = _load_script("fetch_sarif_schema")
CONTENT = b'{"synthetic": "schema"}\n'
REAL_SHA256 = fetch.SCHEMA_SHA256


class FakeHTTPS(urllib.request.HTTPSHandler):
    """Answer every HTTPS request locally and record the requested URLs."""

    def __init__(
        self,
        body: bytes = CONTENT,
        status: int = 200,
        location: str | None = None,
        error: Exception | None = None,
    ) -> None:
        super().__init__()
        self.body, self.status, self.location = body, status, location
        self.error = error
        self.urls: list[str] = []

    def https_open(self, request: urllib.request.Request):
        self.urls.append(request.full_url)
        if self.error:
            raise self.error
        headers = email.message.Message()
        if self.location:
            headers["Location"] = self.location
        response = urllib.response.addinfourl(
            io.BytesIO(self.body), headers, request.full_url, self.status
        )
        response.msg = "synthetic"
        return response


@pytest.fixture(autouse=True)
def _synthetic_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fetch, "SCHEMA_SHA256", hashlib.sha256(CONTENT).hexdigest())


def _prepare(output: Path, handler: FakeHTTPS) -> str:
    return fetch.prepare(output, fetch.build_opener(handler))


def test_pins_match_the_validator_the_checker_and_the_report() -> None:
    from stackvigia.reporting import sarif

    assert REAL_SHA256 == validate_sarif.SCHEMA_SHA256
    assert REAL_SHA256 in check_dist.VENDORED.values()
    assert fetch.SCHEMA_URL.startswith("https://docs.oasis-open.org/")
    assert fetch.SCHEMA_URL in vars(sarif).values()


def test_valid_bytes_are_written_once_and_then_reused(tmp_path: Path) -> None:
    output = tmp_path / "schema.json"
    handler = FakeHTTPS()

    assert _prepare(output, handler) == "downloaded and verified"
    assert output.read_bytes() == CONTENT
    assert _prepare(output, handler) == "verified existing"

    assert handler.urls == [fetch.SCHEMA_URL]
    assert list(tmp_path.iterdir()) == [output]


@pytest.mark.parametrize(
    ("handler", "message"),
    [
        (FakeHTTPS(body=CONTENT + b" "), "SHA-256 mismatch"),
        (FakeHTTPS(body=b""), "SHA-256 mismatch"),
        (FakeHTTPS(body=b"x" * (fetch.MAX_BYTES + 1)), "larger than"),
        (FakeHTTPS(status=404), "HTTP error: status 404"),
        (FakeHTTPS(status=500), "HTTP error: status 500"),
        (FakeHTTPS(status=203), "unexpected HTTP response"),
        (FakeHTTPS(error=TimeoutError("timed out")), "timed out"),
        (FakeHTTPS(error=ConnectionResetError("reset")), "reset"),
        (
            FakeHTTPS(error=ssl.SSLCertVerificationError("bad certificate")),
            "bad certificate",
        ),
    ],
)
def test_failed_downloads_leave_no_file(
    tmp_path: Path, handler: FakeHTTPS, message: str
) -> None:
    with pytest.raises(fetch.FetchError, match=message):
        _prepare(tmp_path / "schema.json", handler)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(
    "location", ["https://docs.oasis-open.org/other.json", "http://example.invalid/"]
)
def test_redirects_are_refused(tmp_path: Path, status: int, location: str) -> None:
    handler = FakeHTTPS(status=status, location=location)

    with pytest.raises(fetch.FetchError, match=f"redirect refused: status {status}"):
        _prepare(tmp_path / "schema.json", handler)

    assert handler.urls == [fetch.SCHEMA_URL]
    assert list(tmp_path.iterdir()) == []


def test_a_slow_download_is_abandoned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetch, "TOTAL_TIMEOUT", -1.0)
    with pytest.raises(fetch.FetchError, match="download exceeded"):
        _prepare(tmp_path / "schema.json", FakeHTTPS())
    assert list(tmp_path.iterdir()) == []


def test_the_default_opener_verifies_certificates() -> None:
    (https,) = (
        handler
        for handler in fetch.build_opener().handlers
        if isinstance(handler, urllib.request.HTTPSHandler)
    )
    assert https._context.verify_mode is ssl.CERT_REQUIRED
    assert https._context.check_hostname is True


def test_an_existing_different_file_is_never_overwritten(tmp_path: Path) -> None:
    output = tmp_path / "schema.json"
    output.write_bytes(b"user data")
    handler = FakeHTTPS()

    with pytest.raises(fetch.FetchError, match="not overwritten"):
        _prepare(output, handler)

    assert output.read_bytes() == b"user data"
    assert handler.urls == []


def test_directories_and_symlinks_are_refused(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_bytes(CONTENT)
    link = tmp_path / "link.json"
    link.symlink_to(target)
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "absent.json")

    for output in (tmp_path, link, dangling):
        with pytest.raises(fetch.FetchError, match="not a regular file"):
            _prepare(output, FakeHTTPS())
    assert not (tmp_path / "absent.json").exists()


def test_a_file_that_appears_during_the_download_is_kept(tmp_path: Path) -> None:
    output = tmp_path / "schema.json"
    output.write_bytes(b"appeared")

    with pytest.raises(fetch.FetchError, match="cannot write"):
        fetch.write_new(output, CONTENT)

    assert output.read_bytes() == b"appeared"
    assert list(tmp_path.iterdir()) == [output]


def test_an_interrupted_write_leaves_no_partial_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(descriptor: int) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(fetch.FetchError, match="disk full"):
        _prepare(tmp_path / "schema.json", FakeHTTPS())
    assert list(tmp_path.iterdir()) == []


def test_paths_inside_the_project_and_missing_directories_are_refused(
    tmp_path: Path,
) -> None:
    handler = FakeHTTPS()
    inside = ROOT / "tests" / "synthetic-fixture.json"

    with pytest.raises(fetch.FetchError, match="inside the project"):
        _prepare(inside, handler)
    with pytest.raises(fetch.FetchError, match="directory does not exist"):
        _prepare(tmp_path / "missing" / "schema.json", handler)

    assert not inside.exists()
    assert handler.urls == []


def test_main_reports_failure_with_a_nonzero_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "schema.json"
    output.write_bytes(b"wrong")

    assert fetch.main(["--output", str(output)]) == 1
    assert "SHA-256 mismatch" in capsys.readouterr().err
