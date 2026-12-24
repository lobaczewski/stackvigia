"""Download the official OASIS SARIF 2.1.0 schema as a local test fixture.

Usage: python scripts/fetch_sarif_schema.py --output /path/outside/checkout.json

The schema is third-party material that this project does not distribute. This
development-only helper fetches it from the pinned OASIS URL over verified
HTTPS, refuses redirects, and writes it only if its SHA-256 matches. An
existing file is reused if it is already the exact schema and is never
overwritten otherwise. The scanner and the tests never run this script. Point
STACKVIGIA_SARIF_SCHEMA at the written file to run the schema validation.
"""

import argparse
import hashlib
import http.client
import os
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

SCHEMA_URL = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
# Kept in sync with scripts/validate_sarif.py (checked by the tests).
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
MAX_BYTES = 1024 * 1024  # The schema is about 110 KiB.
SOCKET_TIMEOUT = 20.0  # Seconds without progress on one network operation.
TOTAL_TIMEOUT = 60.0  # Seconds for reading the whole body.
CHECKOUT = Path(__file__).resolve().parent.parent


class FetchError(Exception):
    """The fixture could not be prepared; nothing was written."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Make every redirect an HTTPError instead of following it."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def build_opener(
    *handlers: urllib.request.BaseHandler,
) -> urllib.request.OpenerDirector:
    """Return an opener that verifies TLS and refuses redirects."""
    https = urllib.request.HTTPSHandler(context=ssl.create_default_context())
    return urllib.request.build_opener(*(handlers or (https,)), _NoRedirect)


def verify(content: bytes, origin: str) -> bytes:
    """Return ``content`` if it is the pinned schema, or raise FetchError."""
    digest = hashlib.sha256(content).hexdigest()
    if digest != SCHEMA_SHA256:
        raise FetchError(
            f"SHA-256 mismatch for {origin}: {digest} (expected {SCHEMA_SHA256})"
        )
    return content


def download(opener: urllib.request.OpenerDirector | None = None) -> bytes:
    """Return the verified schema bytes from the pinned URL."""
    deadline = time.monotonic() + TOTAL_TIMEOUT
    content = bytearray()
    try:
        with (opener or build_opener()).open(
            SCHEMA_URL, timeout=SOCKET_TIMEOUT
        ) as response:
            if response.status != 200 or response.geturl() != SCHEMA_URL:
                raise FetchError(f"unexpected HTTP response: {response.status}")
            while chunk := response.read1(65536):
                content += chunk
                if len(content) > MAX_BYTES:
                    raise FetchError(f"response is larger than {MAX_BYTES} bytes")
                if time.monotonic() > deadline:
                    raise FetchError(f"download exceeded {TOTAL_TIMEOUT:.0f} seconds")
    except urllib.error.HTTPError as error:
        error.close()
        kind = "redirect refused" if 300 <= error.code < 400 else "HTTP error"
        raise FetchError(f"{kind}: status {error.code} from {SCHEMA_URL}") from error
    except (OSError, http.client.HTTPException) as error:
        raise FetchError(f"cannot download {SCHEMA_URL}: {error}") from error
    return verify(bytes(content), SCHEMA_URL)


def check_existing(path: Path) -> None:
    """Raise FetchError unless ``path`` is a regular file with the exact schema."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise FetchError(f"{path} exists and is not a regular file")
        with path.open("rb") as handle:
            content = handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise FetchError(f"cannot read {path}: {error}") from error
    try:
        verify(content, str(path))
    except FetchError as error:
        raise FetchError(f"{error}; it was not overwritten") from None


def write_new(path: Path, content: bytes) -> None:
    """Create ``path`` atomically with complete content, never replacing a file."""
    try:
        descriptor, name = tempfile.mkstemp(prefix=".sarif-fixture-", dir=path.parent)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            # Unlike a rename, link() fails if the target appeared meanwhile.
            os.link(name, path)
        finally:
            os.unlink(name)
    except OSError as error:
        raise FetchError(f"cannot write {path}: {error}") from error


def prepare(output: Path, opener: urllib.request.OpenerDirector | None = None) -> str:
    """Ensure ``output`` holds the exact schema; return what was done."""
    if output.parent.resolve().is_relative_to(CHECKOUT):
        raise FetchError(
            f"{output} is inside the project; choose a path outside it, so the "
            "schema cannot be committed or packaged"
        )
    if os.path.lexists(output):
        check_existing(output)
        return "verified existing"
    if not output.parent.is_dir():
        raise FetchError(f"directory does not exist: {output.parent}")
    write_new(output, download(opener))
    return "downloaded and verified"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, required=True)
    output = parser.parse_args(argv).output.absolute()
    try:
        action = prepare(output)
    except FetchError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"{action}: {output} (SHA-256 {SCHEMA_SHA256})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
