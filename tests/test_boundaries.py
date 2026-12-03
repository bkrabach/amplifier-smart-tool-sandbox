"""Untrusted provider/catalog responses and interrupted-download recovery."""

import hashlib
import io
import json
import socket
import sys

import pytest

from sandbox_computer.capabilities.sources import sources
from sandbox_computer.providers.qmp import QMP
from sandbox_computer.schemas import SandboxComputerError


@pytest.mark.parametrize(
    ("command", "response"),
    [
        ("guest-exec", []),
        ("guest-exec", {"pid": True}),
        ("guest-exec-status", {"exited": True}),
        ("guest-exec-status", {"exited": "yes", "exitcode": 0}),
        ("guest-exec-status", {"exited": True, "exitcode": 0, "out-data": "%%%"}),
        ("guest-file-open", "handle"),
        ("guest-file-read", {"count": 3, "eof": True, "buf-b64": "YQ=="}),
        ("guest-file-read", {"count": 3, "eof": True}),
        ("guest-file-write", {"count": -1}),
    ],
)
def test_malformed_guest_response_never_becomes_a_success(command, response):
    client, server = socket.socketpair()
    channel = QMP.__new__(QMP)
    channel.socket = client
    channel.stream = client.makefile("rb")
    try:
        server.sendall(json.dumps({"return": response}).encode() + b"\n")
        with pytest.raises(SandboxComputerError) as failed:
            channel.call(command)
        assert failed.value.code == "malformed-guest-response"
        assert "never automatically replayed" in failed.value.remedy
    finally:
        channel.close()
        server.close()


@pytest.mark.parametrize(("os_name", "raw"), [("ubuntu", b"{}"), ("ubuntu", b"null"), ("macos", b"not plist")])
def test_catalog_schema_changes_have_named_failures(monkeypatch, tmp_path, os_name, raw):
    monkeypatch.setattr(sources, "_get", lambda url: raw)
    with pytest.raises(SandboxComputerError) as failed:
        sources.resolve_source(os_name, "arm64", state_root=tmp_path / "state")
    assert failed.value.code == "catalog-changed"


@pytest.fixture
def media():
    if sys.platform not in ("linux", "darwin"):
        pytest.skip("Downloaded-source store requires a POSIX provider host")
    return sources.SourceRecord(
        os="ubuntu",
        architecture="arm64",
        release="test",
        selector="test",
        catalog_url=sources.UBUNTU,
        catalog_sha256="0" * 64,
        retrieved_at="test",
        media_url="https://cloud-images.ubuntu.com/test.img",
        expected_sha256=hashlib.sha256(b"image").hexdigest(),
    )


def test_interrupted_download_is_preserved(monkeypatch, tmp_path, media):
    from sandbox_computer.runtime.store import Store

    root = Store(tmp_path / "state").root
    (root / "sources").mkdir()
    partial = root / "sources" / (media.expected_sha256 + ".partial")
    partial.write_bytes(b"earlier evidence")
    with pytest.raises(SandboxComputerError) as failed:
        sources.fetch_source(media, root)
    assert failed.value.code == "download-recovery-required"
    assert partial.read_bytes() == b"earlier evidence"


def test_failed_download_removes_only_its_own_partial(monkeypatch, tmp_path, media):
    class Response(io.BytesIO):
        url = media.media_url

        def read1(self, size=-1):
            raise TimeoutError("test interruption")

    monkeypatch.setattr(sources, "_open", lambda *args: Response(b""))
    with pytest.raises(SandboxComputerError) as failed:
        sources.fetch_source(media, tmp_path / "state")
    assert failed.value.code == "source-download-failed"
    assert not list((tmp_path / "state/sources").glob("*.partial"))


@pytest.mark.parametrize("expected_bytes", [None, 5])
def test_hash_mismatch_is_not_accepted(monkeypatch, tmp_path, media, expected_bytes):
    media = media.model_copy(update={"media_bytes": expected_bytes})

    class Response(io.BytesIO):
        url = media.media_url

    monkeypatch.setattr(sources, "_open", lambda *args: Response(b"altered"))
    with pytest.raises(SandboxComputerError) as failed:
        sources.fetch_source(media, tmp_path / "state")
    assert failed.value.code == "source-hash-mismatch"
    assert failed.value.details == {
        "expected_sha256": media.expected_sha256,
        "actual_sha256": hashlib.sha256(b"altered").hexdigest(),
        "bytes_received": len(b"altered"),
        "expected_bytes": media.media_bytes,
    }
    assert not list((tmp_path / "state/sources").glob("*.img"))
    assert not list((tmp_path / "state/sources").glob("*.partial"))


def test_microsoft_static_evaluation_media_uses_verified_fetch(monkeypatch, tmp_path, media):
    media = media.model_copy(
        update={
            "os": "windows",
            "media_url": "https://software-static.download.prss.microsoft.com/evaluation.iso",
        }
    )

    class Response(io.BytesIO):
        url = media.media_url

    def download(url, timeout, allowed):
        assert url == media.media_url
        assert "software-static.download.prss.microsoft.com" in allowed
        return Response(b"image")

    monkeypatch.setattr(sources, "_open", download)
    result = sources.fetch_source(media, tmp_path / "state")
    assert result["cached"] is False
    assert result["sha256"] == hashlib.sha256(b"image").hexdigest()
    assert (tmp_path / "state/sources" / (media.expected_sha256 + ".img")).read_bytes() == b"image"


@pytest.mark.parametrize(
    "url",
    [
        "https://software-static.download.prss.microsoft.com.example/evaluation.iso",
        "https://other.software-static.download.prss.microsoft.com/evaluation.iso",
        "http://software-static.download.prss.microsoft.com/evaluation.iso",
        "https://user:password@software-static.download.prss.microsoft.com/evaluation.iso",
    ],
)
def test_microsoft_media_untrusted_variants_refused_before_download(monkeypatch, tmp_path, media, url):
    def download(*args):
        pytest.fail("Untrusted media must be refused before a request")

    monkeypatch.setattr(sources, "_open", download)
    with pytest.raises(SandboxComputerError) as failed:
        sources.fetch_source(media.model_copy(update={"media_url": url}), tmp_path / "state")
    assert failed.value.code == "untrusted-source"
    assert not (tmp_path / "state").exists()


@pytest.mark.parametrize(
    "redirect",
    [
        "http://cloud-images.ubuntu.com/image",
        "https://untrusted.example/image",
        "https://u:p@cloud-images.ubuntu.com/image",
    ],
)
def test_redirect_rejected_before_destination_request(monkeypatch, redirect):
    handlers = []

    class Opener:
        def open(self, url, timeout):
            return handlers[0].redirect_request(None, None, 302, "", {}, redirect)

    def build(handler):
        handlers.append(handler)
        return Opener()

    monkeypatch.setattr(sources.urllib.request, "build_opener", build)
    with pytest.raises(SandboxComputerError) as failed:
        sources._open("https://cloud-images.ubuntu.com/image", 1, sources.ALLOWED_MEDIA)
    assert failed.value.code == "untrusted-redirect"


def test_truncated_guest_output_is_explicit():
    from sandbox_computer.providers.qmp import _validate_guest_response

    with pytest.raises(SandboxComputerError) as failed:
        _validate_guest_response("guest-exec-status", {"exited": True, "exitcode": 0, "out-truncated": True})
    assert failed.value.code == "guest-output-truncated"


def test_trickling_catalog_cannot_extend_total_deadline(monkeypatch):
    class Response(io.BytesIO):
        url = sources.UBUNTU

    clock = iter([0, 91])
    monkeypatch.setattr(sources.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(sources, "_open", lambda *args: Response(b"trickle"))
    with pytest.raises(SandboxComputerError) as failed:
        sources._get(sources.UBUNTU)
    assert failed.value.code == "source-unavailable"


def test_windows_latest_ignores_preview_text_and_unreleased_rows(monkeypatch, tmp_path):
    raw = b"""<p>Preview 29H2</p><table>
    <tr><td>25H2</td><td>General Availability Channel</td><td>2025-09-30</td><td>support</td><td>support</td><td>update</td><td>date</td><td>26200.100</td></tr>
    <tr><td>29H2</td><td>General Availability Channel</td><td>2029-09-30</td><td>support</td><td>support</td><td>update</td><td>date</td><td>29999.100</td></tr></table>"""
    monkeypatch.setattr(sources, "_get", lambda url: raw)
    monkeypatch.setattr(sources, "now", lambda: "2026-12-02T00:00:00+00:00")
    if sys.platform not in ("linux", "darwin"):
        assert sources._windows_releases(raw) == {"25H2": "26200.100"}
    else:
        record = sources.resolve_source("windows", "x86_64", state_root=tmp_path / "state")
        assert record.release == "25H2"
        assert record.build == "26200.100"


def test_windows_unknown_release_table_fails_instead_of_guessing(monkeypatch, tmp_path):
    monkeypatch.setattr(sources, "_get", lambda url: b"<p>New preview 29H2; previous release 25H2</p>")
    with pytest.raises(SandboxComputerError) as failed:
        sources.resolve_source("windows", "x86_64", state_root=tmp_path / "state")
    assert failed.value.code == "catalog-changed"
