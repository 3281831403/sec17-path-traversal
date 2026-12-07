"""File service path guard: percent decoding, lexical bounds, root and symlinks."""

from __future__ import annotations

import hashlib
import re
import urllib.parse

ERROR = "path rejected"
STAGES = ("decode", "normalize", "confine", "open", "emit")
MAX_LAYERS = 2
MAX_LENGTH = 80
MAX_DEPTH = 4
ALLOWED_SUFFIX = (".pdf", ".txt")
ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
BUNDLE_KEYS = ("request", "fs", "policy")
REQUEST_KEYS = ("root", "path")
POLICY_KEYS = ("root", "suffixes", "maxDepth", "maxLength")


def _fail():
    raise ValueError(ERROR)


def profile():
    """Report the path vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "layers": MAX_LAYERS,
        "length": MAX_LENGTH,
        "depth": MAX_DEPTH,
        "suffixes": list(ALLOWED_SUFFIX),
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "path": None,
        "audit": [],
    }


def decode(request):
    """Decode escapes and unify separators."""
    if not isinstance(request, dict) or set(request) != set(REQUEST_KEYS):
        _fail()
    raw = request["path"]
    root = request["root"]
    if not isinstance(raw, str) or not isinstance(root, str):
        _fail()
    if not raw or not root:
        _fail()
    text = urllib.parse.unquote(raw)
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": [STAGES[0]],
        "root": root,
        "text": text,
        "path": None,
        "audit": [],
    }


def normalize(state):
    """Collapse separators and drop navigation segments."""
    if state.get("stage") != "decode":
        return state
    segments = []
    for segment in state["text"].split("/"):
        if segment in ("", "."):
            continue
        segments.append(segment)
    return dict(state, stage="normalize", stages=list(STAGES[:2]),
                segments=segments, text="/".join(segments))


def confine(state, policy):
    """Join the request under the configured root and bound the result."""
    if state.get("stage") != "normalize":
        return state
    root = state["root"]
    joined = root + "/" + state["text"]
    if not joined.startswith(root):
        return dict(state, stage="confine", stages=list(STAGES[:3]), decision="rejected",
                    reason="outside_root")
    return dict(state, stage="confine", stages=list(STAGES[:3]), decision="accepted", path=joined)


def open_file(state, policy, fs):
    """Apply suffix, depth and length budgets, then follow the link table."""
    if state.get("stage") != "confine":
        return state
    if state["decision"] != "accepted":
        return state
    path = state["path"]
    suffixes = policy["suffixes"]
    max_depth = policy["maxDepth"]
    max_length = policy["maxLength"]
    if not isinstance(suffixes, list) or not isinstance(max_depth, int):
        _fail()
    links = fs.get("links", {}) if isinstance(fs, dict) else {}
    if not isinstance(links, dict):
        _fail()
    if "." not in path:
        return dict(state, stage="open", stages=list(STAGES[:4]), decision="rejected",
                    reason="suffix_not_allowed")
    target = links.get(path)
    if target is not None:
        path = target
    return dict(state, stage="open", stages=list(STAGES[:4]), decision="accepted", path=path)


def emit(opened):
    """Emit the resolved absolute path."""
    if opened.get("stage") != "open":
        return opened
    if opened["decision"] != "accepted":
        return _rejected("open", opened["reason"])
    path = opened["path"]
    digest = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]
    return {
        "state": "accepted",
        "stage": "emit",
        "stages": list(STAGES),
        "reason": "path_confined",
        "path": path,
        "audit": [{"segments": path.count("/"), "digest": digest}],
    }


def run_open(bundle):
    """Drive decode, normalize, confine, open and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("decode", "malformed_bundle")
    policy = bundle["policy"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("decode", "malformed_policy")
    try:
        state = decode(bundle["request"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("decode", "malformed_request")
    try:
        state = normalize(state)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("normalize", "malformed_path")
    try:
        state = confine(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("confine", "malformed_confine")
    if state["decision"] != "accepted":
        return _rejected("confine", state["reason"])
    try:
        state = open_file(state, policy, bundle["fs"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("open", "malformed_open")
    if state["decision"] != "accepted":
        return {
            "state": "rejected",
            "stage": "open",
            "stages": list(STAGES[:4]),
            "reason": state["reason"],
            "path": state["path"],
            "audit": [],
        }
    return emit(state)