"""Public acceptance tests for the path confinement exercise (surface level)."""

from __future__ import annotations

from pathguard import STAGES, profile, run_open

ROOT = "/srv/files"
FS = {"links": {"/srv/files/pub/link.pdf": "/srv/files/reports/2026/q1.pdf"}}


def policy(**over):
    base = {
        "root": ROOT,
        "suffixes": [".pdf", ".txt"],
        "maxDepth": 4,
        "maxLength": 80,
    }
    base.update(over)
    return base


def bundle(path="reports/2026/q1.pdf", root=ROOT, fs=None, **over):
    return {
        "request": {"root": root, "path": path},
        "fs": dict(FS if fs is None else fs),
        "policy": policy(**over),
    }


def test_profile_and_confined_path():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["layers"] == 2 and front["length"] == 80
    assert front["depth"] == 4
    assert front["suffixes"] == [".pdf", ".txt"]

    out = run_open(bundle(path="reports\\2026\\q1.pdf"))
    assert out["state"] == "accepted" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["path"] == "/srv/files/reports/2026/q1.pdf"


def test_dotdot_segment_is_refused():
    out = run_open(bundle(path="reports/../q1.pdf"))
    assert out["state"] == "rejected" and out["stage"] == "normalize"
    assert out["reason"] == "dotdot_segment"
    assert out["path"] is None


def test_over_encoded_traversal_is_refused():
    out = run_open(bundle(path="%2525252e%2525252e/report.pdf"))
    assert out["state"] == "rejected" and out["stage"] == "decode"


def test_encoded_null_is_refused():
    out = run_open(bundle(path="reports/q1%00.pdf"))
    assert out["state"] == "rejected" and out["stage"] == "decode"


def test_suffix_allowlist():
    out = run_open(bundle(path="bin/run.sh"))
    assert out["state"] == "rejected" and out["stage"] == "open"
    assert out["reason"] == "suffix_not_allowed"