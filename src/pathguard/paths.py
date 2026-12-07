"""File service path guard: bounded decoding, lexical bounds, root authority,
separator-aware confinement and symlink re-validation.

The guard drives five ordered stages:

``decode``
    Validate the request envelope, reject NUL bytes before decoding, decode
    percent escapes at most ``MAX_LAYERS`` rounds (re-checking NUL after each
    round), refuse any well-formed escape that still survives the budget, and
    fold every backslash into a slash.
``normalize``
    Split the decoded text into segments.  Empty segments are plain separators;
    the relative segments ``.`` and ``..`` are refused outright rather than
    collapsed.
``confine``
    The policy root is the sole authority: the root declared by the request
    must match it, and the joined path must be the root itself or live beneath
    ``<root>/`` (a separator-aware prefix, so ``/srv/files2`` cannot pass for
    ``/srv/files``).
``open``
    Case-insensitive suffix allow-list, relative-depth and full-length budgets,
    then the link table is followed and the symlink target is re-checked
    against the policy root.
``emit``
    Deterministic accepted envelope with a short path digest.

Every failure is an envelope produced by :func:`_rejected`, pinned to the stage
that failed, with ``path`` set to ``None`` and the ``stages`` list stopping at
that stage.  The pipeline never mutates its inputs and is deterministic for a
given bundle.
"""

from __future__ import annotations

import hashlib
import os
import re
import urllib.parse

ERROR = "path rejected"
STAGES = ("decode", "normalize", "confine", "open", "emit")
MAX_LAYERS = 2
MAX_LENGTH = 80
MAX_DEPTH = 4
ALLOWED_SUFFIX = (".pdf", ".txt")
ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
NUL_BYTE = "\x00"

BUNDLE_KEYS = ("request", "fs", "policy")
REQUEST_KEYS = ("root", "path")
POLICY_KEYS = ("root", "suffixes", "maxDepth", "maxLength")

# Stable rejection reason vocabulary.
R_MALFORMED_BUNDLE = "malformed_bundle"
R_MALFORMED_POLICY = "malformed_policy"
R_MALFORMED_REQUEST = "malformed_request"
R_MALFORMED_PATH = "malformed_path"
R_MALFORMED_CONFINE = "malformed_confine"
R_MALFORMED_OPEN = "malformed_open"
R_NULL_BYTE = "null_byte"
R_ENCODING_LIMIT = "escape_remaining"
R_DOT_SEGMENT = "dot_segment"
R_DOTDOT_SEGMENT = "dotdot_segment"
R_ROOT_MISMATCH = "root_mismatch"
R_OUTSIDE_ROOT = "outside_root"
R_SUFFIX_NOT_ALLOWED = "suffix_not_allowed"
R_DEPTH_EXCEEDED = "depth_exceeded"
R_LENGTH_EXCEEDED = "length_exceeded"
R_LINK_OUTSIDE_ROOT = "link_outside_root"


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
    """Build the uniform rejection envelope: rollback to ``stage``, no path."""
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "path": None,
        "audit": [],
    }


def _root_base(root):
    """Return the root with trailing separators removed (``/`` stays ``/``)."""
    if not isinstance(root, str) or not root:
        _fail()
    base = root.rstrip("/")
    return base if base else "/"


def _within_root(path, root_base):
    """Separator-aware containment: ``path`` is the root or beneath ``root/``."""
    if not isinstance(path, str) or not path:
        return False
    if root_base == "/":
        return path.startswith("/")
    return path == root_base or path.startswith(root_base + "/")


def _target_within_root(target, root_base):
    """Containment for a symlink target.

    The target is server-provided but may contain navigation segments, so it is
    lexically normalized (without touching the filesystem) before the
    separator-aware prefix check; ``/root/../outside`` therefore cannot pass.
    """
    if not isinstance(target, str) or not target:
        return False
    return _within_root(os.path.normpath(target), os.path.normpath(root_base))


def _suffix_of(path):
    """Final extension including the leading dot, lower-cased; ``''`` if none."""
    return os.path.splitext(path)[1].lower()


def _as_int(value):
    """Strict integer check that rejects booleans (``bool`` subclasses ``int``)."""
    return isinstance(value, int) and not isinstance(value, bool)


def decode(request):
    """Validate the request, bound percent decoding and unify separators."""
    if not isinstance(request, dict) or set(request) != set(REQUEST_KEYS):
        _fail()
    raw = request["path"]
    declared_root = request["root"]
    if not isinstance(raw, str) or not isinstance(declared_root, str):
        _fail()
    if not raw or not declared_root:
        _fail()

    # NUL bytes are forbidden in the raw input before any decoding.
    if NUL_BYTE in raw:
        return _rejected("decode", R_NULL_BYTE)

    # At most MAX_LAYERS decode rounds.  A round only runs while a well-formed
    # percent escape is present, so a single-encoded input is decoded once and
    # a double-encoded segment fully resolves after two rounds.
    text = raw
    for _ in range(MAX_LAYERS):
        if not ESCAPE.search(text):
            break
        text = urllib.parse.unquote(text)
        # NUL bytes produced by decoding (e.g. %00 or %2500) are refused.
        if NUL_BYTE in text:
            return _rejected("decode", R_NULL_BYTE)

    if NUL_BYTE in text:
        return _rejected("decode", R_NULL_BYTE)

    # After the budget is spent, any surviving well-formed escape means the
    # input carried more encoding layers than allowed (or tried to smuggle
    # one); reject at the decode stage instead of letting it land later.
    if ESCAPE.search(text):
        return _rejected("decode", R_ENCODING_LIMIT)

    # Backslashes are path separators on the served filesystem semantics;
    # doing this after decoding also catches %5c -> '\'.
    text = text.replace("\\", "/")

    return {
        "state": "decoded",
        "stage": "decode",
        "stages": [STAGES[0]],
        "root": declared_root,
        "text": text,
        "path": None,
        "audit": [],
    }


def normalize(state):
    """Split on ``/`` and refuse every relative navigation segment."""
    if not isinstance(state, dict) or state.get("stage") != "decode":
        return state
    if state.get("state") == "rejected":
        return state
    text = state["text"]
    if not isinstance(text, str):
        _fail()

    segments = []
    for segment in text.split("/"):
        if segment == "":
            # Repeated/leading/trailing separators carry no segment.
            continue
        if segment == ".":
            return _rejected("normalize", R_DOT_SEGMENT)
        if segment == "..":
            return _rejected("normalize", R_DOTDOT_SEGMENT)
        segments.append(segment)

    return dict(
        state,
        stage="normalize",
        stages=list(STAGES[:2]),
        segments=segments,
        text="/".join(segments),
    )


def confine(state, policy):
    """Use the policy root as authority, verify the request root and confine."""
    if not isinstance(state, dict) or state.get("stage") != "normalize":
        return state
    if state.get("state") == "rejected":
        return state
    if not isinstance(policy, dict):
        _fail()

    policy_root = policy["root"]
    root_base = _root_base(policy_root)

    # The root always comes from policy.  A request-declared root that differs
    # is an authority mismatch and is refused rather than trusted.
    if state.get("root") != policy_root:
        return _rejected("confine", R_ROOT_MISMATCH)

    relative = state["text"]
    joined = policy_root + "/" + relative

    # Must sit strictly under the root followed by a separator (or equal the
    # root), so a sibling prefix such as /srv/files2 never matches /srv/files.
    if not _within_root(joined, root_base):
        return _rejected("confine", R_OUTSIDE_ROOT)

    return dict(
        state,
        stage="confine",
        stages=list(STAGES[:3]),
        root=policy_root,
        root_base=root_base,
        decision="accepted",
        path=joined,
    )


def open_file(state, policy, fs):
    """Apply suffix/depth/length budgets, then follow and re-confine links."""
    if not isinstance(state, dict) or state.get("stage") != "confine":
        return state
    if state.get("state") == "rejected" or state.get("decision") != "accepted":
        return state

    path = state["path"]
    suffixes = policy["suffixes"]
    max_depth = policy["maxDepth"]
    max_length = policy["maxLength"]

    if not isinstance(suffixes, list):
        _fail()
    allowed_suffixes = set()
    for item in suffixes:
        if not isinstance(item, str) or not item:
            _fail()
        lowered = item.lower()
        allowed_suffixes.add(lowered if lowered.startswith(".") else "." + lowered)

    if not _as_int(max_depth) or max_depth < 0:
        _fail()
    if not _as_int(max_length) or max_length <= 0:
        _fail()

    links = fs.get("links", {}) if isinstance(fs, dict) else {}
    if not isinstance(links, dict):
        _fail()

    # Suffix must be on the allow-list, compared case-insensitively.  Checking
    # for the presence of any dot is not sufficient: .sh/.exe/.env are refused.
    if _suffix_of(path) not in allowed_suffixes:
        return _rejected("open", R_SUFFIX_NOT_ALLOWED)

    # Relative hierarchy budget: number of segments in the submitted path.
    if len(state.get("segments", ())) > max_depth:
        return _rejected("open", R_DEPTH_EXCEEDED)

    # Full resolved join length budget (the complete absolute path).
    if len(path) > max_length:
        return _rejected("open", R_LENGTH_EXCEEDED)

    # Follow the (simulated) symlink table and re-validate the target against
    # the same root confinement; a link pointing outside is refused.
    target = links.get(path)
    if target is not None:
        if not isinstance(target, str) or not target:
            _fail()
        root_base = state.get("root_base") or _root_base(policy["root"])
        if not _target_within_root(target, root_base):
            return _rejected("open", R_LINK_OUTSIDE_ROOT)
        path = target

    return dict(
        state,
        stage="open",
        stages=list(STAGES[:4]),
        decision="accepted",
        path=path,
    )


def emit(opened):
    """Emit the resolved absolute path with a deterministic audit digest."""
    if not isinstance(opened, dict) or opened.get("stage") != "open":
        return opened
    if opened.get("state") == "rejected":
        return opened
    if opened.get("decision") != "accepted":
        return _rejected("open", opened.get("reason") or ERROR)

    path = opened["path"]
    if not isinstance(path, str) or not path:
        return _rejected("open", R_OUTSIDE_ROOT)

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
        return _rejected("decode", R_MALFORMED_BUNDLE)

    policy = bundle["policy"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("decode", R_MALFORMED_POLICY)

    request = bundle["request"]
    fs = bundle["fs"]

    try:
        state = decode(request)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("decode", R_MALFORMED_REQUEST)
    if state.get("state") == "rejected":
        return state

    try:
        state = normalize(state)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("normalize", R_MALFORMED_PATH)
    if state.get("state") == "rejected":
        return state

    try:
        state = confine(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("confine", R_MALFORMED_CONFINE)
    if state.get("state") == "rejected":
        return state

    try:
        state = open_file(state, policy, fs)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("open", R_MALFORMED_OPEN)
    if state.get("state") == "rejected":
        return state

    return emit(state)
