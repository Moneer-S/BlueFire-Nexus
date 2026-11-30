"""Fail-closed response proof boundary for a range path step.

The path executor owns when evidence may be correlated: only around the real
published command and after its ordinary effect check has a result. Response
components own the evidence. Only an absent effect plus positive proof becomes
blocked; a mode flag, command exit, HTTP status, or SSH denial alone never does.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol

ProofResult = Literal["pass", "fail", "error"]
MAX_EVIDENCE_ITEMS = 16
MAX_EVIDENCE_BYTES = 32 * 1024


@dataclass(frozen=True)
class BlockProof:
    """The bounded result of correlating one fresh refusal with one response."""

    result: ProofResult
    basis: str
    evidence: tuple[Mapping[str, object], ...] = ()

    def __post_init__(self) -> None:
        if self.result not in ("pass", "fail", "error"):
            raise ValueError("a block proof result must be pass, fail or error")
        if not isinstance(self.basis, str) or not self.basis.strip() or len(self.basis) > 500:
            raise ValueError("a block proof basis must be non-empty text of at most 500 characters")
        if not isinstance(self.evidence, tuple) or len(self.evidence) > MAX_EVIDENCE_ITEMS:
            raise ValueError(f"block proof evidence must be a tuple of at most {MAX_EVIDENCE_ITEMS} items")
        if self.result == "pass" and not self.evidence:
            raise ValueError("a passing block proof must retain positive evidence")
        if not all(isinstance(item, Mapping) for item in self.evidence):
            raise ValueError("each block proof evidence item must be a mapping")
        try:
            encoded = json.dumps(self.evidence, ensure_ascii=False, sort_keys=True).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise ValueError("block proof evidence must be JSON data") from error
        if len(encoded) > MAX_EVIDENCE_BYTES:
            raise ValueError(f"block proof evidence must be at most {MAX_EVIDENCE_BYTES} UTF-8 bytes")


class BlockProofProvider(Protocol):
    """A response component bound to one live sealed run.

    `before` returns an opaque fresh cursor, or None when that response is not
    active. `after` returns positive, negative, or uncertain evidence after the
    real attempt. It must never decide from the path command's exit alone.
    """

    def before(self, response_id: str, step: Mapping[str, object]) -> object | None: ...

    def after(
        self,
        response_id: str,
        step: Mapping[str, object],
        cursor: object,
    ) -> BlockProof | None: ...


@dataclass(frozen=True)
class _Prepared:
    kind: str
    value: object


class RuntimeBlockProofs:
    """Combine the response provider with the web firewall's real audit proof."""

    def __init__(self, run: object, delegate: BlockProofProvider | None):
        self.run = run
        self.delegate = delegate

    def before(self, response_id: str, step: Mapping[str, object]) -> object | None:
        if response_id == "web-firewall":
            cursor = getattr(self.run, "web_firewall_cursor", None)
            if not callable(cursor):
                return None
            try:
                prepared = cursor()
            except Exception as error:  # the proof must fail closed without aborting collection
                return _Prepared("error", type(error).__name__)
            return None if prepared is None else _Prepared("web-firewall-open", prepared)
        if self.delegate is None:
            return None
        try:
            prepared = self.delegate.before(response_id, step)
        except Exception as error:  # the provider's raw diagnostics remain in its manifest section
            return _Prepared("error", type(error).__name__)
        return None if prepared is None else _Prepared("delegate", prepared)

    def finish(
        self,
        response_id: str,
        step: Mapping[str, object],
        cursor: object,
    ) -> object:
        """Close the WAF window immediately after the real request returns or raises.

        SSH response evidence is already scoped by its delegate cursor, so its
        prepared cursor passes through unchanged.
        """

        if not isinstance(cursor, _Prepared):
            return _Prepared("finish-error", "unprepared cursor")
        if cursor.kind in ("error", "delegate"):
            return cursor
        if cursor.kind != "web-firewall-open" or response_id != "web-firewall":
            return _Prepared("finish-error", "mismatched cursor")
        finish = getattr(self.run, "web_firewall_finish", None)
        if not callable(finish):
            return _Prepared("finish-error", "missing finish hook")
        try:
            finish(cursor.value)
        except Exception as error:  # retain an uncertain proof instead of masking the path result
            return _Prepared("finish-error", type(error).__name__)
        return _Prepared("web-firewall", cursor.value)

    def after(
        self,
        response_id: str,
        step: Mapping[str, object],
        cursor: object,
    ) -> BlockProof | None:
        if not isinstance(cursor, _Prepared):
            return BlockProof("error", "the response proof cursor was not the one prepared for this step")
        if cursor.kind == "error":
            return BlockProof("error", "the response proof could not snapshot fresh evidence before the step")
        if cursor.kind == "web-firewall-open":
            return BlockProof("error", "the web-firewall evidence window was not closed after the step")
        if cursor.kind == "finish-error":
            return BlockProof("error", "the web-firewall evidence window could not be closed after the step")
        if cursor.kind == "web-firewall":
            prove = getattr(self.run, "web_firewall_proof", None)
            source = step.get("_source_ip")
            request = step.get("_request")
            if (
                not callable(prove)
                or not isinstance(source, str)
                or not source
                or not isinstance(request, Mapping)
                or request.get("uri_path") != "/search.php"
                or request.get("request_method") != "GET"
                or request.get("user_agent_prefix") != "sqlmap/"
            ):
                return BlockProof("error", "the web-firewall proof lacks its closed real-request identity")
            try:
                evidence = prove(
                    cursor.value,
                    source_ip=source,
                    uri_path=request["uri_path"],
                    request_method=request["request_method"],
                    user_agent_prefix=request["user_agent_prefix"],
                )
            except Exception:
                return BlockProof("error", "the web-firewall audit evidence could not be verified")
            if evidence is None:
                return BlockProof(
                    "fail",
                    "no fresh disruptive ModSecurity transaction matched this published request",
                )
            if not isinstance(evidence, Mapping):
                return BlockProof("error", "the web-firewall proof returned malformed evidence")
            try:
                return BlockProof(
                    "pass",
                    "a fresh ModSecurity transaction interrupted this attacker-origin request",
                    (dict(evidence),),
                )
            except ValueError:
                return BlockProof("error", "the web-firewall proof returned unbounded evidence")
        if cursor.kind != "delegate" or self.delegate is None:
            return BlockProof("error", "the response proof adapter did not match its prepared cursor")
        try:
            proof = self.delegate.after(response_id, step, cursor.value)
        except Exception:
            return BlockProof("error", "the response evidence could not be verified")
        if proof is None or isinstance(proof, BlockProof):
            return proof
        return BlockProof("error", "the response proof adapter returned malformed evidence")


def for_run(run: object) -> RuntimeBlockProofs | None:
    """The real proof providers installed by this run, or None when neither is present."""

    delegate = getattr(run, "block_proofs", None)
    has_web = callable(getattr(run, "web_firewall_cursor", None))
    if delegate is None and not has_web:
        return None
    return RuntimeBlockProofs(run, delegate)
