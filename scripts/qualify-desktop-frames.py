"""Opt-in rendered-desktop measurement using a caller-owned known-positive PPM.

This qualification example polls QEMU display data, not guest commands. Static
wallpaper/dock regions are specific to your fixture; visually review accepted frames.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import time
from unittest.mock import patch

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle.lifecycle import _verify_baseline
from sandbox_computer.capabilities.measure import measure
from sandbox_computer.providers.qemu import QemuProvider
from sandbox_computer.providers.qmp import QMP
from sandbox_computer.runtime.store import Store


def pixels(path):
    with path.open("rb") as stream:
        if stream.readline().strip() != b"P6":
            raise ValueError("Use a binary P6 RGB PPM reference")
        line = stream.readline()
        while line.startswith(b"#"):
            line = stream.readline()
        width, height = map(int, line.split())
        if not 100 <= width <= 4096 or not 100 <= height <= 4096 or width * height > 4194304:
            raise ValueError("Reference resolution exceeds this bounded example")
        if stream.readline().strip() != b"255":
            raise ValueError("Use an8-bit RGB PPM")
        content = stream.read(width * height * 3 + 1)
        if len(content) != width * height * 3:
            raise ValueError("PPM content length does not match resolution")
        return width, height, content


def difference(actual, expected, width, height, region):
    x0, y0, x1, y1 = region
    total = count = 0
    for y in range(int(height * y0), int(height * y1), 4):
        for x in range(int(width * x0), int(width * x1), 4):
            offset = (y * width + x) * 3
            for channel in range(3):
                total += abs(actual[offset + channel] - expected[offset + channel])
                count += 1
    return total / count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--checks", type=Path, required=True)
    parser.add_argument(
        "--reference", type=Path, required=True, help="Privately reviewed known-positive desktop P6 PPM"
    )
    parser.add_argument(
        "--output", type=Path, required=True, help="New private receipt; accepted frames still need visual review"
    )
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--visual-wait", type=int, default=30)
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink() or not 1 <= args.visual_wait <= 60:
        parser.error("Use a new output and visual wait of1-60seconds")
    width, height, expected = pixels(args.reference)
    checks = lib.parse_readiness_checks(args.checks.read_text())
    store = Store(args.state_root)
    baseline = store.baseline(args.baseline)
    if baseline.spec.provider != "qemu" or baseline.spec.guest_os != "linux" or not baseline.spec.desktop:
        parser.error("This example qualifies an explicitly prepared Linux QEMU desktop")
    _verify_baseline(store, baseline)
    label = hashlib.sha256(args.operation_id.encode()).hexdigest()[:32]
    parent = store.root / "qualification-frames"
    parent.mkdir(mode=0o700, exist_ok=True)
    directory = parent / label
    directory.mkdir(mode=0o700, exist_ok=False)
    original = measure._checks
    frames = []

    def visual(state, value, probes):
        report = original(state, value, probes)
        if not report["desktop_ready"]:
            raise ValueError("Supply complete boot/login/application desktop checks")
        began = time.monotonic()
        attempt = 0
        while time.monotonic() - began < args.visual_wait:
            target = directory / (value.id + "-" + str(attempt) + ".ppm")
            with QMP(QemuProvider(state.root).socket(value.id, "qmp")) as qmp:
                qmp.call("screendump", {"filename": str(target)})
            w, h, content = pixels(target)
            if (w, h) != (width, height):
                raise ValueError("Reference and current display resolutions differ")
            background = difference(content, expected, width, height, (0.08, 0.06, 0.88, 0.88))
            dock = difference(content, expected, width, height, (0, 0.045, 0.054, 0.41))
            if background < 5 and dock < 7:
                frames.append(
                    {
                        "instance_id": value.id,
                        "file": str(target),
                        "readiness_id": report["readiness_id"],
                        "additional_visual_wait_seconds": time.monotonic() - began,
                        "background_mean_absolute_difference": background,
                        "dock_mean_absolute_difference": dock,
                        "attempt": attempt,
                    }
                )
                (directory / "accepted.json").write_text(json.dumps(frames, indent=2) + "\n")
                return report
            attempt += 1
            time.sleep(0.5)
        raise RuntimeError("No expected rendered frame within the visual bound; retain guest and private frames")

    with patch.object(measure, "_checks", side_effect=visual):
        result = lib.measure(
            args.baseline,
            args.operation_id,
            args.owner,
            runs=args.runs,
            checks=checks,
            continuity=False,
            action="run",
            state_root=store.root,
        )
    if result["state"] != "complete" or len(frames) != args.runs:
        raise AssertionError("The series has no complete set of accepted frames")
    _verify_baseline(store, store.baseline(baseline.id, baseline.revision))
    result["visual_observation"] = {
        "reference_sha256": hashlib.sha256(args.reference.read_bytes()).hexdigest(),
        "poll_interval_seconds": 0.5,
        "background_region": [0.08, 0.06, 0.88, 0.88],
        "dock_region": [0, 0.045, 0.054, 0.41],
        "frames": frames,
        "scope": "Caller-known static reference regions, not universal desktop or hostile-kernel attestation. Capture/poll overhead included. Independently inspect every accepted frame before a rendered-desktop claim.",
        "source_hashes_unchanged": True,
    }
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps(
            {
                "state": result["state"],
                "tool_version": lib.version(),
                "summary": result["summary"],
                "accepted_frames": len(frames),
                "independent_visual_review_required": True,
            }
        )
    )


if __name__ == "__main__":
    main()
