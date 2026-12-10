"""Resolve current releases from retained official catalogs, without model guesses."""

import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import plistlib
import re
import stat
import time
from typing import Any
import urllib.error
from urllib.parse import urljoin, urlparse
import urllib.request

from pydantic import Field

from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import DataModel, SandboxComputerError

UBUNTU = "https://cloud-images.ubuntu.com/releases/streams/v1/com.ubuntu.cloud:released:download.json"
APPLE = "https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml"
WINDOWS = "https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information"
ALLOWED_MEDIA = {
    "cloud-images.ubuntu.com",
    "updates.cdn-apple.com",
    "download.microsoft.com",
    "software-download.microsoft.com",
    "software.download.prss.microsoft.com",
}


class SourceRecord(DataModel):
    os: str
    architecture: str
    release: str
    build: str | None = None
    selector: str
    catalog_url: str
    catalog_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    retrieved_at: str
    media_url: str | None = None
    expected_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    expected_sha1: str | None = Field(default=None, pattern=r"^[a-f0-9]{40}$")
    media_bytes: int | None = None
    limitations: list[str] = Field(default_factory=list)


def _get(url: str, limit: int = 32 * 1024 * 1024) -> bytes:
    try:
        deadline = time.monotonic() + 90
        with _open(url, 25, {urlparse(url).hostname or ""}) as response:
            if urlparse(response.url).scheme != "https":
                raise ValueError("HTTPS is required")
            chunks = []
            count = 0
            while chunk := response.read1(65536):
                count += len(chunk)
                if count > limit or time.monotonic() > deadline:
                    raise ValueError("Catalog exceeds its size or time bound")
                chunks.append(chunk)
        return b"".join(chunks)
    except (OSError, ValueError) as error:
        raise SandboxComputerError(
            "source-unavailable",
            f"Official source could not be resolved ({type(error).__name__}).",
            f"Retry {url} or explicitly select a previously pinned release; no stale latest result is substituted.",
        ) from error


def resolve_source(
    os_name: str, architecture: str, selector: str = "latest-stable", state_root: Path | None = None
) -> SourceRecord:
    try:
        return _resolve_source(os_name, architecture, selector, state_root)
    except (KeyError, TypeError, ValueError, IndexError, plistlib.InvalidFileException) as error:
        raise SandboxComputerError(
            "catalog-changed",
            "The official catalog no longer matches the expected release schema.",
            "Review the official source and update the adapter; no guessed release is substituted.",
        ) from error


def _resolve_source(os_name: str, architecture: str, selector: str, state_root: Path | None) -> SourceRecord:
    if architecture not in ("arm64", "x86_64"):
        raise SandboxComputerError(
            "unsupported-architecture",
            "Catalog resolution supports arm64 and x86_64.",
            "Use a supported architecture or supply explicitly licensed pinned media.",
        )
    url = UBUNTU if os_name == "ubuntu" else APPLE if os_name == "macos" else WINDOWS if os_name == "windows" else None
    if url is None:
        raise SandboxComputerError(
            "unsupported-source",
            f"No official catalog adapter for {os_name}.",
            "Use ubuntu, macos or windows, or explicitly import pinned authorized media.",
        )
    raw = _get(url)
    common: dict[str, Any] = {
        "os": os_name,
        "architecture": architecture,
        "selector": selector,
        "catalog_url": url,
        "catalog_sha256": hashlib.sha256(raw).hexdigest(),
        "retrieved_at": now(),
    }
    if os_name == "ubuntu":
        catalog = json.loads(raw)
        arch = "amd64" if architecture == "x86_64" else architecture
        candidates = []
        for product in catalog["products"].values():
            if product.get("arch") != arch or not product.get("supported"):
                continue
            if selector == "latest-lts" and "LTS" not in product.get("release_title", ""):
                continue
            if selector not in ("latest-stable", "latest-lts") and product.get("version") != selector:
                continue
            candidates.append(product)
        if not candidates:
            raise SandboxComputerError(
                "release-unavailable",
                "No supported Ubuntu release matches this selector.",
                "Choose a supported pinned release; old images are never substituted for latest.",
            )
        selected = max(candidates, key=lambda p: tuple(int(x) for x in p["version"].split(".")))
        build = max(selected["versions"])
        item = selected["versions"][build]["items"].get("disk1.img")
        if item is None:
            raise SandboxComputerError(
                "media-unavailable",
                "The resolved release has no qcow2 cloud image.",
                "Choose explicit official installation media for the requested architecture.",
            )
        record = SourceRecord(
            **common,
            release=selected["version"],
            build=build,
            media_url=urljoin("https://cloud-images.ubuntu.com/", item["path"]),
            expected_sha256=item["sha256"],
            media_bytes=item.get("size"),
            limitations=[
                "Cloud images are prepared server baselines, not first-boot desktop installers.",
                "Guest OS identity and compatibility still require live verification.",
            ],
        )
    elif os_name == "macos":
        if architecture != "arm64":
            raise SandboxComputerError(
                "unsupported-architecture",
                "This official restore catalog adapter supports Apple Silicon macOS only.",
                "Intel macOS remains a separate supported-hardware investigation.",
            )
        catalog = plistlib.loads(raw)
        versions = catalog["MobileDeviceSoftwareVersionsByVersion"]["1"]["MobileDeviceSoftwareVersions"][
            "VirtualMac2,1"
        ]
        restores = [value["Restore"] for value in versions.values() if "Restore" in value]
        if selector != "latest-stable":
            restores = [r for r in restores if r["ProductVersion"] == selector]
        if not restores:
            raise SandboxComputerError(
                "release-unavailable",
                "The official restore catalog does not offer this macOS release.",
                "Supply authorized compatible pinned restore media; no older release is selected automatically.",
            )
        selected = max(restores, key=lambda r: tuple(int(x) for x in r["ProductVersion"].split(".")))
        record = SourceRecord(
            **common,
            release=selected["ProductVersion"],
            build=selected["BuildVersion"],
            media_url=selected["FirmwareURL"],
            expected_sha1=selected.get("FirmwareSHA1"),
            limitations=[
                "Apple restore signature and hardware compatibility must be checked by Virtualization.framework.",
                "Latest released and latest supported on a particular host can differ.",
            ],
        )
    else:
        releases = _windows_releases(raw)
        if not releases:
            raise SandboxComputerError(
                "catalog-changed",
                "The Microsoft release page could not be parsed.",
                "Review the official page and update the catalog adapter; no model-supplied release is used.",
            )
        selected = (
            max(set(releases), key=lambda x: (int(x[:2]), int(x[-1]))) if selector == "latest-stable" else selector
        )
        if selected not in releases:
            raise SandboxComputerError(
                "release-unavailable",
                "The requested Windows release is not in the official release page.",
                "Use an offered pinned release with appropriately licensed media.",
            )
        record = SourceRecord(
            **common,
            release=selected,
            build=releases[selected],
            limitations=[
                "Appropriately licensed media is required; no Windows image or product key is redistributed.",
                "Evaluation media is available through Microsoft Evaluation Center and its terms.",
                "General-availability release information does not establish eligibility on every device or architecture.",
            ],
        )
    store = Store(state_root)
    cache = store.root / "sources"
    cache.mkdir(mode=0o700, exist_ok=True)
    label = hashlib.sha256(record.model_dump_json().encode()).hexdigest()
    (cache / (label + ".json")).write_text(record.model_dump_json(indent=2))
    (cache / (record.catalog_sha256 + ".catalog")).write_bytes(raw)
    return record


def _windows_releases(raw: bytes) -> dict[str, str]:
    class ReleaseRows(HTMLParser):
        def __init__(self):
            super().__init__()
            self.rows = []
            self.row = None
            self.cell = None

        def handle_starttag(self, tag, attrs):
            if tag == "tr":
                self.row = []
            elif tag in ("td", "th"):
                self.cell = []

        def handle_data(self, data):
            if self.cell is not None:
                self.cell.append(data)

        def handle_endtag(self, tag):
            if tag in ("td", "th") and self.row is not None and self.cell is not None:
                self.row.append(" ".join("".join(self.cell).split()))
                self.cell = None
            elif tag == "tr" and self.row is not None:
                self.rows.append(self.row)
                self.row = None

    parser = ReleaseRows()
    parser.feed(raw.decode(errors="strict"))
    today = now()[:10]
    return {
        row[0]: row[7]
        for row in parser.rows
        if len(row) == 8
        and re.fullmatch(r"2[0-9]H[12]", row[0])
        and row[1] == "General Availability Channel"
        and re.fullmatch(r"\d{4}-\d{2}-\d{2}", row[2])
        and row[2] <= today
        and re.fullmatch(r"\d+\.\d+", row[7])
    }


def fetch_source(
    record: SourceRecord, state_root: Path | None = None, max_bytes: int = 32 * 1024**3
) -> dict[str, object]:
    if record.media_url is None or not record.expected_sha256:
        raise SandboxComputerError(
            "source-verification-required",
            "Automatic fetch requires official media with a published SHA256.",
            "Use engine-verified signed Apple restore media or obtain licensed Microsoft media and its published hash explicitly.",
        )
    return _fetch_verified(
        record.media_url,
        record.expected_sha256,
        state_root,
        max_bytes,
        ALLOWED_MEDIA,
        expected_bytes=record.media_bytes,
    )


def _fetch_verified(
    url: str,
    expected_sha256: str,
    state_root: Path | None,
    max_bytes: int,
    allowed: set[str],
    *,
    suffix: str = ".img",
    expected_bytes: int | None = None,
) -> dict[str, object]:
    """One bounded verified cache/download owner for media and fixed preset packages."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in allowed or parsed.username or parsed.password:
        raise SandboxComputerError(
            "untrusted-source",
            "Media URL is outside the supported official hosts.",
            "Resolve media from an official catalog; arbitrary redirects or credentials are not accepted.",
        )
    store = Store(state_root)
    cache = store.root / "sources"
    cache.mkdir(mode=0o700, exist_ok=True)
    target = cache / (expected_sha256 + suffix)
    if target.exists() or target.is_symlink():
        from sandbox_computer.runtime.store import digest

        if (
            target.is_symlink()
            or not stat.S_ISREG(target.stat().st_mode)
            or target.stat().st_size > max_bytes
            or (expected_bytes is not None and target.stat().st_size != expected_bytes)
            or digest(target) != expected_sha256
        ):
            raise SandboxComputerError(
                "cached-media-changed",
                "Cached media no longer matches its pinned hash.",
                "Inspect the retained source; it is never silently replaced or used.",
            )
        return {"path": str(target), "sha256": expected_sha256, "cached": True}
    temporary = target.with_suffix(".partial")
    with store.lock("fetch-" + expected_sha256[:32]):
        if temporary.exists() or temporary.is_symlink():
            raise SandboxComputerError(
                "download-recovery-required",
                "An earlier download left a partial artifact.",
                "Inspect the retained partial file before explicitly removing it and retrying.",
            )
        created = False
        deadline = time.monotonic() + 1800
        try:
            with _open(url, 30, allowed) as response, temporary.open("xb") as output:
                created = True
                final = urlparse(response.url)
                if final.scheme != "https" or final.hostname not in allowed or final.username or final.password:
                    raise SandboxComputerError(
                        "untrusted-redirect",
                        "Media redirected outside the allowed official hosts.",
                        "Review the official source instead of following an arbitrary mirror.",
                    )
                digest = hashlib.sha256()
                count = 0
                while chunk := response.read1(1024 * 1024):
                    if time.monotonic() > deadline:
                        raise TimeoutError("Media exceeded its total download deadline")
                    count += len(chunk)
                    if count > max_bytes:
                        raise SandboxComputerError(
                            "media-too-large",
                            "Download exceeded the configured size limit.",
                            "Select bounded media or explicitly raise the limit after checking capacity.",
                        )
                    digest.update(chunk)
                    output.write(chunk)
            if digest.hexdigest() != expected_sha256 or (expected_bytes is not None and count != expected_bytes):
                raise SandboxComputerError(
                    "source-hash-mismatch",
                    "Downloaded media does not match the official pinned checksum.",
                    "Do not boot this image; inspect the source and refresh the catalog.",
                )
            temporary.replace(target)
        except OSError as error:
            raise SandboxComputerError(
                "source-download-failed",
                f"The pinned media download failed ({type(error).__name__}).",
                "Check connectivity and private storage, then retry explicitly; no image was accepted.",
            ) from error
        except BaseException:
            raise
        finally:
            if created:
                temporary.unlink(missing_ok=True)
    return {"path": str(target), "sha256": expected_sha256, "cached": False, "bytes": count}


def _open(url: str, timeout: float, allowed: set[str]):
    class OfficialRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            parsed = urlparse(newurl)
            if parsed.scheme != "https" or parsed.hostname not in allowed or parsed.username or parsed.password:
                raise SandboxComputerError(
                    "untrusted-redirect",
                    "The official source redirected outside its allowed HTTPS hosts.",
                    "Review the source; the redirect destination was not contacted.",
                )
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return urllib.request.build_opener(OfficialRedirect()).open(url, timeout=timeout)
