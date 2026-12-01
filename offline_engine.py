"""Synthetic-only adapter for the source-derived receipt verifier and oracles.

No execution, filesystem observation, key generation, provider, or dispatch.
The caller supplies trusted expected scopes and fixture bytes.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import PurePosixPath

from evidence_receipt import EvidenceReceipt
from criterion_oracles import ArtifactCriterion, parse_artifact_criterion


@dataclass(frozen=True)
class Scope:
    parent: str
    child: str
    run: str
    call: str


@dataclass(frozen=True)
class Observation:
    path: str
    normalized_text: str
    sha256: str


def _canonical(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _mac(key, prefix, payload):
    return hmac.new(key, prefix + payload, hashlib.sha256).hexdigest()


def fixture_path(value):
    """Accept only canonical absolute synthetic POSIX paths."""
    if not isinstance(value, str) or not value.startswith("/fixture/"):
        return None
    if "\\" in value or ".." in value.split("/") or str(PurePosixPath(value)) != value:
        return None
    return value


def fixture_record(scope, path, text, key):
    """Construct a synthetic read_file receipt in the original HMAC format."""
    if fixture_path(path) is None or type(key) is not bytes or len(key) != 32:
        raise ValueError("invalid fixture scope or key")
    payload = _canonical({"path": path, "text": text})
    fields = {
        "tool": "read_file", "tool_call_id": scope.call, "status": "ok",
        "result_bytes": len(payload),
        "result_hmac_sha256": _mac(key, b"payload:", payload),
        "parent_session_id": scope.parent, "child_session_id": scope.child,
        "run_id": scope.run,
    }
    return {**fields, "receipt_hmac_sha256": _mac(key, b"receipt:", _canonical(fields))}, payload.decode("utf-8")


def verify_observation(scope, record, claim, key):
    """Fail closed for the deliberately narrow synthetic read-file schema."""
    expected_fields = {
        "tool", "tool_call_id", "status", "result_bytes", "result_hmac_sha256",
        "parent_session_id", "child_session_id", "run_id", "receipt_hmac_sha256",
    }
    try:
        if type(record) is not dict or set(record) != expected_fields:
            return None
        if record["tool"] != "read_file" or record["tool_call_id"] != scope.call:
            return None
        if type(key) is not bytes or len(key) != 32 or not isinstance(claim, str):
            return None
        raw = claim.encode("utf-8")
        if len(claim) > 32768 or len(raw) != record["result_bytes"]:
            return None
        if not hmac.compare_digest(_mac(key, b"payload:", raw), record["result_hmac_sha256"]):
            return None
        checked = EvidenceReceipt.from_host_tool_receipts(
            [record], key=key, expected_parent_session_id=scope.parent,
            expected_child_session_id=scope.child, expected_run_id=scope.run,
            entry_status="completed", claimed_readback=claim,
            require_all_readbacks=True,
        )
        if checked.status != "completed" or checked.errors or checked.unresolved or not checked.readback_matches_host_output:
            return None
        body = json.loads(claim)
        if type(body) is not dict or set(body) != {"path", "text"} or raw != _canonical(body):
            return None
        path, text = body["path"], body["text"]
        if fixture_path(path) is None or type(text) is not str:
            return None
        return Observation(path, text, hashlib.sha256(text.encode("utf-8")).hexdigest())
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError, UnicodeError, OverflowError):
        return None


def independent_verdict(criterion_text, first, second):
    """Two distinct expected child/run/call scopes and keys must agree.

    Inputs are (trusted Scope, record, claim, fixture key). Independence of
    the real host or observer is outside this offline demonstration.
    """
    criterion = parse_artifact_criterion(criterion_text, fixture_path)
    if not isinstance(criterion, ArtifactCriterion):
        return "UNVERIFIABLE"
    a, b = first[0], second[0]
    if (a.parent != b.parent or a.child == b.child or a.run == b.run or
            a.call == b.call or first[3] == second[3]):
        return "FAIL"
    observed_a, observed_b = verify_observation(*first), verify_observation(*second)
    if observed_a is None or observed_b is None or observed_a != observed_b:
        return "FAIL"
    return "PASS" if criterion.matches(observed_a) and criterion.matches(observed_b) else "FAIL"
