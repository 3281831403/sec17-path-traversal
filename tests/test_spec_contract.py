"""Spec-conformance contract for the hardened path guard (private-clause self-check).

Covers every clause of the work order beyond the surface-level public tests:
bounded double decoding, NUL rejection, backslash unification, relative
segment refusal, policy-root authority, separator-aware confinement, symlink
re-target validation, case-insensitive suffix allow-list, depth/length
boundaries, uniform rollback envelopes, determinism and input non-mutation.
Runs under the project pytest configuration (``pythonpath = ["src"]``).
"""

from __future__ import annotations

import copy
import hashlib

import pytest

from pathguard import STAGES, profile, run_open
from pathguard.paths import (
    ALLOWED_SUFFIX,
    MAX_DEPTH,
    MAX_LENGTH,
    MAX_LAYERS,
    decode,
    normalize,
    confine,
    open_file,
    emit,
)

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


def bundle(path="reports/2026/q1.pdf", root=ROOT, fs=None, pol=None, **over):
    return {
        "request": {"root": root, "path": path},
        "fs": dict(FS if fs is None else fs),
        "policy": pol if pol is not None else policy(**over),
    }


def rej(out, stage, reason=None):
    assert out["state"] == "rejected", out
    assert out["stage"] == stage, out
    assert out["path"] is None, out
    assert out["stages"] == list(STAGES[: STAGES.index(stage) + 1]), out
    if reason is not None:
        assert out["reason"] == reason, out


# ---------- profile / constants ----------

def test_profile_contract():
    front = profile()
    assert front["stages"] == list(STAGES) == [
        "decode", "normalize", "confine", "open", "emit"]
    assert front["layers"] == 2 == MAX_LAYERS
    assert front["length"] == 80 == MAX_LENGTH
    assert front["depth"] == 4 == MAX_DEPTH
    assert front["suffixes"] == [".pdf", ".txt"] == list(ALLOWED_SUFFIX)


# ---------- happy paths ----------

def test_plain_accepted():
    out = run_open(bundle())
    assert out["state"] == "accepted" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["path"] == "/srv/files/reports/2026/q1.pdf"
    assert out["reason"] == "path_confined"
    assert out["audit"][0]["digest"] == hashlib.sha256(
        out["path"].encode()).hexdigest()[:16]
    assert out["audit"][0]["segments"] == out["path"].count("/")


def test_backslashes_normalized_everywhere():
    for p, expected in [
        ("reports\\2026\\q1.pdf", "/srv/files/reports/2026/q1.pdf"),
        ("reports\\2026\\Q1.PDF", "/srv/files/reports/2026/Q1.PDF"),
        ("%5creports%5c2026%5cq1.pdf", "/srv/files/reports/2026/q1.pdf"),
        ("reports\\\\2026\\\\q1.txt", "/srv/files/reports/2026/q1.txt"),
    ]:
        out = run_open(bundle(path=p))
        assert out["state"] == "accepted", (p, out)
        assert out["path"] == expected, (p, out["path"])


def test_suffix_case_insensitive():
    for p in ["reports/Q1.PDF", "reports/q1.Pdf", "notes/note.TXT", "a/b.TxT"]:
        out = run_open(bundle(path=p))
        assert out["state"] == "accepted", (p, out)


def test_symlink_inside_root_is_followed():
    out = run_open(bundle(path="pub/link.pdf"))
    assert out["state"] == "accepted", out
    assert out["path"] == "/srv/files/reports/2026/q1.pdf"
    assert out["stages"] == list(STAGES)


def test_symlink_chain_table_miss_is_plain_path():
    out = run_open(bundle(path="pub/other.pdf",
                          fs={"links": {"/srv/files/pub/link.pdf": ROOT + "/x.pdf"}}))
    assert out["state"] == "accepted"
    assert out["path"] == "/srv/files/pub/other.pdf"


# ---------- decoding rules ----------

@pytest.mark.parametrize("p", [
    "%2525252e%2525252e/report.pdf",   # 4 layers -> escape survives 2 rounds
    "%25252e%25252e/report.pdf",       # 3 layers -> %2e survives
    "a%25252520b.pdf",                 # triple-encoded space
])
def test_over_deep_encoding_rejected_at_decode(p):
    rej(run_open(bundle(path=p)), "decode")


def test_mixed_encoding_exactly_two_rounds_resolves():
    # Round 1: %25 -> '%' and %32 -> '2'; the trailing 'e' completes a new
    # %2e escape in the output.  Round 2 decodes it to '.', producing x..pdf
    # (the literal '.pdf' suffix stays).  No escape survives -> accepted.
    out = run_open(bundle(path="x%25%32e.pdf"))
    assert out["state"] == "accepted", out
    assert out["path"] == "/srv/files/x..pdf"


def test_double_encoded_dotdot_decodes_then_normalize_refuses():
    # Exactly two layers: two rounds fully resolve to ../ -> normalize rejects.
    out = run_open(bundle(path="%252e%252e/report.pdf"))
    rej(out, "normalize", "dotdot_segment")


def test_single_encoded_dotdot_caught_at_normalize():
    out = run_open(bundle(path="%2e%2e/report.pdf"))
    rej(out, "normalize", "dotdot_segment")
    out2 = run_open(bundle(path="reports%2f..%2fq1.pdf"))
    rej(out2, "normalize", "dotdot_segment")


@pytest.mark.parametrize("p", [
    "reports/q1%00.pdf",
    "reports/q1\x00.pdf",
    "%00etc/passwd.pdf",
    "reports/%2500q.pdf",          # double-encoded NUL -> decoded NUL
    "a%00b.txt",
])
def test_null_bytes_rejected_at_decode(p):
    rej(run_open(bundle(path=p)), "decode", "null_byte")


def test_benign_percent_and_malformed_sequences_are_literal():
    # A lone '%' or truncated escape is not a well-formed percent escape.
    out = run_open(bundle(path="100%done.pdf"))
    assert out["state"] == "accepted", out
    assert out["path"] == "/srv/files/100%done.pdf"
    out = run_open(bundle(path="a%2.pdf"))
    assert out["state"] == "accepted", out
    assert out["path"] == "/srv/files/a%2.pdf"


def test_decode_round_count_is_bounded_at_two():
    req = {"root": ROOT, "path": "%252e%252e/x.pdf"}  # double encoded
    state = decode(req)
    assert state["stage"] == "decode"
    assert state["text"] == "../x.pdf"


# ---------- relative segments ----------

@pytest.mark.parametrize("p,reason", [
    ("reports/../q1.pdf", "dotdot_segment"),
    ("../q1.pdf", "dotdot_segment"),
    ("reports/../../etc/passwd.pdf", "dotdot_segment"),
    ("reports/./q1.pdf", "dot_segment"),
    ("./q1.pdf", "dot_segment"),
    ("reports/2026/./q1.pdf", "dot_segment"),
    ("reports/..\\q1.pdf", "dotdot_segment"),
    ("reports\\..\\q1.pdf", "dotdot_segment"),
])
def test_relative_segments_refused(p, reason):
    rej(run_open(bundle(path=p)), "normalize", reason)


def test_empty_segments_are_separators_not_traversal():
    out = run_open(bundle(path="reports//2026///q1.pdf"))
    assert out["state"] == "accepted", out
    assert out["path"] == "/srv/files/reports/2026/q1.pdf"
    out = run_open(bundle(path="/reports/2026/q1.pdf"))
    assert out["state"] == "accepted", out
    assert out["path"] == "/srv/files/reports/2026/q1.pdf"


# ---------- root authority and confinement ----------

def test_request_root_mismatch_rejected_at_confine():
    out = run_open(bundle(path="reports/2026/q1.pdf", root="/srv/attacker"))
    rej(out, "confine", "root_mismatch")


def test_request_root_equal_but_policy_differs_via_policy():
    pol = policy(root="/srv/other")
    out = run_open(bundle(path="reports/2026/q1.pdf", root=ROOT, pol=pol))
    rej(out, "confine", "root_mismatch")


def test_sibling_root_prefix_cannot_escape():
    # Crafted state where joined string would share the root textual prefix;
    # the separator-aware check rejects /srv/files2 style roots.
    pol = policy(root="/srv/files")
    # Direct stage-level check of the prefix guard.
    state = {"stage": "normalize", "state": "decoded",
             "root": "/srv/files", "text": "../files2/x.pdf",
             "segments": ["..", "files2", "x.pdf"]}
    # normalize would already refuse '..'; verify helper semantics instead via
    # a root whose name is a prefix of the attacker target.
    from pathguard.paths import _within_root, _root_base
    assert _within_root("/srv/files2/x.pdf", _root_base("/srv/files")) is False
    assert _within_root("/srv/files/x.pdf", _root_base("/srv/files")) is True
    assert _within_root("/srv/files", _root_base("/srv/files")) is True


def test_confine_uses_policy_root_not_request_root():
    # Request matches nothing; policy root authoritative and equal check fails
    # first when they differ.  When they agree, output uses policy spelling.
    out = run_open(bundle(path="a.pdf", root="/srv/files/",
                          pol=policy(root="/srv/files")))
    # Raw strings differ by trailing slash -> strict mismatch refusal.
    rej(out, "confine", "root_mismatch")


# ---------- symlink targets ----------

@pytest.mark.parametrize("target", [
    "/etc/passwd",
    "/etc/shadow",
    "/srv/secret/key.pem",
    "/srv/files2/evil.pdf",
    "/srv/files/../outside/x.pdf",
    "/tmp/run.sh",
])
def test_evil_symlink_target_rejected_at_open(target):
    fs = {"links": {f"{ROOT}/pub/evil.pdf": target}}
    out = run_open(bundle(path="pub/evil.pdf", fs=fs))
    rej(out, "open", "link_outside_root")


def test_symlink_target_inside_root_with_allowed_suffix_accepted():
    fs = {"links": {f"{ROOT}/pub/a.txt": f"{ROOT}/reports/2026/notes.txt"}}
    out = run_open(bundle(path="pub/a.txt", fs=fs))
    assert out["state"] == "accepted", out
    assert out["path"] == f"{ROOT}/reports/2026/notes.txt"


def test_symlink_to_config_like_target_blocked_by_root_check():
    # The incident shape: preview path is an allowed-looking link whose target
    # is a server config outside the asset root.
    fs = {"links": {f"{ROOT}/uploads/preview.pdf": "/etc/nginx/nginx.conf"}}
    out = run_open(bundle(path="uploads/preview.pdf", fs=fs))
    rej(out, "open", "link_outside_root")


# ---------- suffix allow-list ----------

@pytest.mark.parametrize("p", [
    "bin/run.sh", "etc/passwd", "config.ini", "key.pem",
    "report.exe", "upload.php", "archive.tar.gz", "noext",
    "q1.PDF.exe", ".env",
])
def test_suffix_whitelist_enforced(p):
    out = run_open(bundle(path=p))
    rej(out, "open", "suffix_not_allowed")


def test_policy_suffixes_are_honored_case_insensitive():
    pol = policy(suffixes=[".png", ".jpg"])
    out = run_open(bundle(path="img/PHOTO.PNG", pol=pol))
    assert out["state"] == "accepted", out
    out = run_open(bundle(path="img/q1.pdf", pol=pol))
    rej(out, "open", "suffix_not_allowed")


# ---------- depth and length budgets ----------

def test_depth_boundary_four_segments_allowed_five_rejected():
    assert run_open(bundle(path="a/b/c/d.pdf"))["state"] == "accepted"  # 4
    out = run_open(bundle(path="a/b/c/d/e.pdf"))                          # 5
    rej(out, "open", "depth_exceeded")


def test_depth_policy_override():
    out = run_open(bundle(path="a/b/c.pdf", pol=policy(maxDepth=2)))
    rej(out, "open", "depth_exceeded")
    assert run_open(bundle(path="a/b.pdf", pol=policy(maxDepth=2)))["state"] == "accepted"


def test_length_boundary_eighty():
    # joined = ROOT (10) + '/' (1) + relative; suffix '.pdf' is 4 of the rel.
    # Total exactly 80 -> allowed; 81 -> rejected.
    rel_ok = "a" * (80 - len(ROOT) - 1 - len(".pdf")) + ".pdf"   # 65 a's
    assert len(ROOT + "/" + rel_ok) == 80
    out = run_open(bundle(path=rel_ok))
    assert out["state"] == "accepted", out
    assert len(out["path"]) == 80

    rel_bad = "a" * (81 - len(ROOT) - 1 - len(".pdf")) + ".pdf"  # 66 a's
    assert len(ROOT + "/" + rel_bad) == 81
    out = run_open(bundle(path=rel_bad))
    rej(out, "open", "length_exceeded")


def test_length_policy_override():
    out = run_open(bundle(path="abcdef.pdf", pol=policy(maxLength=15)))
    rej(out, "open", "length_exceeded")


def test_length_checked_on_full_path_not_relative():
    # Policy root is 65 chars; a 24-char relative name yields a 90-char join.
    long_root = "/srv/" + "r" * 60  # 5 + 60 = 65 chars
    assert len(long_root) == 65
    rel = "a" * 20 + ".pdf"  # 24
    assert len(long_root + "/" + rel) == 90
    pol = policy(root=long_root, maxLength=80)
    out = run_open(bundle(path=rel, root=long_root, pol=pol))
    rej(out, "open", "length_exceeded")


# ---------- malformed envelopes ----------

def test_malformed_bundle_and_policy():
    assert run_open(None)["reason"] == "malformed_bundle"
    assert run_open({"request": {}})["reason"] == "malformed_bundle"
    assert run_open({"request": {}, "fs": {}, "policy": {}})["reason"] == "malformed_policy"
    bad_pol = bundle()
    bad_pol["policy"] = {"root": ROOT}  # missing keys
    rej(run_open(bad_pol), "decode", "malformed_policy")


def test_malformed_request_types():
    for req in [None, {}, {"root": ROOT}, {"root": ROOT, "path": "x.pdf", "extra": 1},
                {"root": 1, "path": "x.pdf"}, {"root": ROOT, "path": 1}]:
        b = bundle()
        b["request"] = req
        out = run_open(b)
        assert out["state"] == "rejected" and out["stage"] == "decode", (req, out)
        assert out["path"] is None


# ---------- determinism and no mutation ----------

def test_repeated_execution_identical():
    b = bundle(path="reports\\2026\\q1.pdf")
    first = run_open(copy.deepcopy(b))
    second = run_open(copy.deepcopy(b))
    assert first == second


def test_inputs_not_mutated():
    b = bundle(path="%252e%252e/pub/link.pdf")
    snapshot = copy.deepcopy(b)
    run_open(b)
    assert b == snapshot
    # Shared FS fixture used via helper must remain intact.
    assert FS["links"]["/srv/files/pub/link.pdf"] == "/srv/files/reports/2026/q1.pdf"


def test_profile_returns_fresh_lists():
    p1 = profile()
    p1["stages"].append("x")
    p1["suffixes"].append(".exe")
    assert profile()["stages"] == list(STAGES)
    assert profile()["suffixes"] == [".pdf", ".txt"]


# ---------- stage function direct contracts ----------

def test_stage_chain_happy():
    req = {"root": ROOT, "path": "pub/link.pdf"}
    s1 = decode(req)
    assert s1["stage"] == "decode"
    s2 = normalize(s1)
    assert s2["stage"] == "normalize" and s2["segments"] == ["pub", "link.pdf"]
    s3 = confine(s2, policy())
    assert s3["stage"] == "confine" and s3["path"] == f"{ROOT}/pub/link.pdf"
    s4 = open_file(s3, policy(), FS)
    assert s4["stage"] == "open" and s4["path"] == f"{ROOT}/reports/2026/q1.pdf"
    s5 = emit(s4)
    assert s5["state"] == "accepted" and s5["stage"] == "emit"


def test_rejection_envelope_stops_stages():
    out = run_open(bundle(path="reports/../q1.pdf"))
    assert out["stages"] == ["decode", "normalize"]
    out = run_open(bundle(path="bin/run.sh"))
    assert out["stages"] == ["decode", "normalize", "confine", "open"]
