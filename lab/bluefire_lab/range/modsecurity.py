"""Pinned ModSecurity/CRS configuration and bounded audit evidence.

The firewall runs inside the existing web host. Its serial JSON audit log is
kept as raw sensor evidence; it is not relabelled as Wazuh or packet telemetry.
A caller takes a byte cursor before a request and asks for evidence only from
the appended, bounded window afterwards.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import math
import re
import shlex
import statistics
from pathlib import Path, PurePosixPath

MODULE_PACKAGE = "libnginx-mod-http-modsecurity"
RULES_PACKAGE = "modsecurity-crs"
SNAPSHOT = "20261120T000000Z"
PACKAGE_VERSIONS = {
    MODULE_PACKAGE: "1.0.3-1build3",
    RULES_PACKAGE: "3.3.5-2",
}
DETECTION = "detection"
BLOCKING = "blocking"
MODES = (DETECTION, BLOCKING)
RULE_ENGINE = {DETECTION: "DetectionOnly", BLOCKING: "On"}
OBSERVED_ENGINE = {DETECTION: "DetectionOnly", BLOCKING: "Enabled"}
MODE_ENV = "BLUEFIRE_WEB_FIREWALL_MODE"
PARANOIA_LEVEL_ENV = "BLUEFIRE_WEB_FIREWALL_PARANOIA_LEVEL"
DEFAULT_PARANOIA_LEVEL = 1
PARANOIA_LEVELS = (1, 2)
AUDIT_LOG = "/var/log/modsecurity/audit.json"
ACTIVE_CONFIG = "/etc/nginx/bluefire-modsecurity.conf"
CONFIGS = {
    DETECTION: "/etc/nginx/bluefire-modsecurity-detection.conf",
    BLOCKING: "/etc/nginx/bluefire-modsecurity-blocking.conf",
}
PL2_CONFIG = "/etc/nginx/bluefire-modsecurity-blocking-pl2.conf"
PL2_ACTION = 'SecAction "id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=2"'
PACKAGE_FILE_SHA256 = {
    "/etc/modsecurity/crs/crs-setup.conf": "bf702cca7e5078eaef50a86084d43582634470e883f133acd966539352fee589",  # pragma: allowlist secret
    "/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf": "76930665d3543d09edfba45be58395dce26e75dbd36cd54159fe793f6692b9a9",  # pragma: allowlist secret
    "/etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf": "b3bbd3f8e26035eeb4f32f5a331794bb5235cb08e594beb9f80a8829e5167b9a",  # pragma: allowlist secret
    "/usr/share/modsecurity-crs/rules/REQUEST-901-INITIALIZATION.conf": "e548d4b1e5080874fb6bd08030a8426d5ee2b8ddf6ab9f4a7d8a9820b40447bf",  # pragma: allowlist secret
    "/usr/share/modsecurity-crs/rules/REQUEST-913-SCANNER-DETECTION.conf": "230b56a9447066e822587bb3cc3abedb8b8b3ec43467edee3bae6d22efe41241",  # pragma: allowlist secret
    "/usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf": "c173d4e4e2d456ea1a7b6254502d607b4e5a5728022468ca8328510299fab9fe",  # pragma: allowlist secret
}
REQUEST_ID_HEADER = "X-Request-ID"
PROBE_URI = "/search.php?q=Blue%20mug"
PROBE_PATH = "/search.php"
PROBE_METHOD = "GET"
PROBE_USER_AGENT_PREFIX = "sqlmap/"
PROBE_USER_AGENT = "sqlmap/1.8.4#stable (https://sqlmap.org)"
ORDINARY_URI = "/"
ORDINARY_USER_AGENT = "bluefire-ordinary-firewall-probe/1"
ORDINARY_REQUESTS = 20
ACTIVATION_CANARY_LABEL = "stock-crs-pl2-activation"
ACTIVATION_CANARY_METHOD = "GET"
ACTIVATION_CANARY_URI = "/"
ACTIVATION_CANARY_HOST = "web"
ACTIVATION_CANARY_USER_AGENT = "python-requests/2.31.0"
ACTIVATION_CANARY_ACCEPT = "*/*"
ACTIVATION_CANARY_STATUS_MARKER = "BLUEFIRE_HTTP_STATUS"
ACTIVATION_CANARY_RAW_FILE = "raw/response/web-firewall/activation-canary.json"
ACTIVATION_CANARY_RULE = "913101"
ACTIVATION_CANARY_TAG = "paranoia-level/2"
ACTIVATION_CANARY_SCORE = "Total Score: 5"
SCANNER_RULE = "913100"
INBOUND_BLOCK_RULE = "949110"
REQUIRED_RULES = frozenset((SCANNER_RULE, INBOUND_BLOCK_RULE))
MAX_AUDIT_WINDOW = 8 * 1024 * 1024
MAX_AUDIT_FILE = 64 * 1024 * 1024
MAX_AUDIT_TRANSACTIONS = 4096
MAX_MESSAGES = 256
MAX_MESSAGE_TAGS = 64
MAX_COMPONENTS = 64
MAX_RUNTIME_OUTPUT = 16 * 1024
MAX_ORDINARY_OUTPUT = 32 * 1024
MAX_PROBE_STDERR = 4 * 1024
MAX_PROBE_RECEIPT = 64 * 1024
MAX_ACTIVATION_CANARY_OUTPUT = 16 * 1024
ACTIVATION_CANARY_REQUEST_ID = re.compile(r"[0-9a-f]{32}")


class ConfigurationError(ValueError):
    """The spec or runtime does not describe the one closed firewall setup."""


class EvidenceError(ValueError):
    """The audit evidence is malformed, contradictory or too large to trust."""


def selected_config(mode: str, paranoia_level: int = DEFAULT_PARANOIA_LEVEL) -> str:
    """Return the one rendered config for an explicit engine/PL selection."""

    if mode not in MODES:
        raise ConfigurationError(f"unknown web firewall mode: {mode}")
    if type(paranoia_level) is not int or paranoia_level not in PARANOIA_LEVELS:
        raise ConfigurationError(f"unknown web firewall paranoia level: {paranoia_level}")
    if mode == DETECTION and paranoia_level != DEFAULT_PARANOIA_LEVEL:
        raise ConfigurationError("detection mode is available only at web firewall paranoia level 1")
    return PL2_CONFIG if paranoia_level == 2 else CONFIGS[mode]


def host_for(spec, mode: str = DETECTION, paranoia_level: int = DEFAULT_PARANOIA_LEVEL) -> str | None:
    """Return the one host carrying both pinned packages, or reject a partial setup."""

    selected_config(mode, paranoia_level)
    required = set(PACKAGE_VERSIONS)
    found: list[str] = []
    for host in spec.hosts.values():
        present = required.intersection(host.packages)
        if present and present != required:
            missing = ", ".join(sorted(required - present))
            raise ConfigurationError(f"web firewall host {host.name} lacks package {missing}")
        if present:
            if "nginx" not in host.services:
                raise ConfigurationError(f"web firewall host {host.name} does not run nginx")
            found.append(host.name)
    if len(found) > 1:
        raise ConfigurationError("the range configures a web firewall on more than one host")
    if not found:
        if mode == BLOCKING:
            raise ConfigurationError("blocking mode was selected, but the range configures no web firewall")
        return None
    if spec.base is None or spec.base.apt_snapshot != SNAPSHOT:
        raise ConfigurationError(
            f"the web firewall packages require Ubuntu snapshot {SNAPSHOT}, not "
            f"{getattr(spec.base, 'apt_snapshot', None)}"
        )
    return found[0]


def config(
    mode: str,
    audit_log: str = AUDIT_LOG,
    *,
    paranoia_level: int = DEFAULT_PARANOIA_LEVEL,
) -> str:
    """The complete project-owned rules file for one runtime mode."""

    try:
        selected_config(mode, paranoia_level)
    except ConfigurationError as error:
        raise ValueError(str(error)) from error
    rendered = f"""\
# The range's web firewall: Ubuntu's ModSecurity nginx module and packaged OWASP CRS.
# Request and response bodies are deliberately absent from the retained audit parts.
Include /etc/nginx/modsecurity.conf
SecRuleEngine {RULE_ENGINE[mode]}
SecStatusEngine Off
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABFHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog {audit_log}
# Ubuntu's Apache loader uses IncludeOptional, which this nginx module rejects.
# These four package files are the same ordered loader entries, all present in the pinned package.
Include /etc/modsecurity/crs/crs-setup.conf
Include /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
Include /usr/share/modsecurity-crs/rules/*.conf
Include /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
"""
    if paranoia_level == 2:
        setup = "Include /etc/modsecurity/crs/crs-setup.conf\n"
        rendered = rendered.replace(setup, setup + PL2_ACTION + "\n", 1)
    return rendered


def expected_config_sha256(
    mode: str,
    audit_log: str = AUDIT_LOG,
    *,
    paranoia_level: int = DEFAULT_PARANOIA_LEVEL,
) -> str:
    """The digest the running host must report for its selected rules file."""

    return hashlib.sha256(config(mode, audit_log, paranoia_level=paranoia_level).encode()).hexdigest()


def manifest(host: str, mode: str, paranoia_level: int = DEFAULT_PARANOIA_LEVEL) -> dict:
    """The declared firewall record, before a running host supplies observations."""

    selected = selected_config(mode, paranoia_level)
    return {
        "host": host,
        "mode": mode,
        "paranoia_level": paranoia_level,
        "snapshot": SNAPSHOT,
        "packages": [
            {
                "package": package,
                "declared_version": version,
                "observed_version": None,
                "snapshot": SNAPSHOT,
            }
            for package, version in PACKAGE_VERSIONS.items()
        ],
        "configuration": {
            "active_file": ACTIVE_CONFIG,
            "selected_file": selected,
            "raw_file": f"raw/hosts/{host}{selected}",
            "copy": None,
            "expected_sha256": expected_config_sha256(mode, paranoia_level=paranoia_level),
            "observed_sha256": None,
            "raw_sha256": None,
            "matches": None,
            "rule_engine": RULE_ENGINE[mode],
            "audit_log": AUDIT_LOG,
        },
        "package_files": [
            {
                "file": path,
                "expected_sha256": digest,
                "observed_sha256": None,
                "raw_file": f"raw/hosts/{host}{path}",
                "copy": None,
            }
            for path, digest in PACKAGE_FILE_SHA256.items()
        ],
        "runtime_receipt": None,
        "ordinary_request_probe": None,
        "activation_canary": None,
        "path_window": None,
        "audit": {
            "file": AUDIT_LOG,
            "raw_file": f"raw/hosts/{host}{AUDIT_LOG}",
            "copy": None,
            "bytes": None,
            "sha256": None,
            "transactions": None,
        },
        "verified": False,
        "error": None,
    }


def runtime_probe() -> str:
    """A fixed in-host probe for package, selected-mode and exact-config observations."""

    packages = " ".join(PACKAGE_VERSIONS)
    package_files = " ".join(PACKAGE_FILE_SHA256)
    return (
        "set -eu; "
        f"mode=${{{MODE_ENV}:-}}; "
        f"paranoia_level=${{{PARANOIA_LEVEL_ENV}:-}}; "
        f'case "$mode:$paranoia_level" in '
        f"{DETECTION}:1) expected={CONFIGS[DETECTION]} ;; "
        f"{BLOCKING}:1) expected={CONFIGS[BLOCKING]} ;; "
        f"{BLOCKING}:2) expected={PL2_CONFIG} ;; *) exit 2;; esac; "
        f"selected=$(readlink -f -- {ACTIVE_CONFIG}); "
        '[ "$selected" = "$expected" ] || exit 2; '
        'set -- $(sha256sum -- "$selected"); digest=$1; '
        'printf "mode\\t%s\\nparanoia_level\\t%s\\nselected\\t%s\\nsha256\\t%s\\n" '
        '"$mode" "$paranoia_level" "$selected" "$digest"; '
        f'for file in {package_files}; do set -- $(sha256sum -- "$file"); '
        'printf "file\\t%s\\t%s\\n" "$file" "$1"; done; '
        "dpkg-query --show --showformat='package\\t${Package}\\t${Status}\\t${Version}\\n' -- " + packages
    )


def parse_runtime(text: str, mode: str, paranoia_level: int = DEFAULT_PARANOIA_LEVEL) -> dict:
    """Parse and verify the fixed runtime probe without retaining unexpected output."""

    try:
        expected_selected = selected_config(mode, paranoia_level)
    except ConfigurationError as error:
        raise EvidenceError(str(error)) from error
    if len(text.encode()) > MAX_RUNTIME_OUTPUT:
        raise EvidenceError("the ModSecurity runtime observation is invalid")
    simple: dict[str, str] = {}
    packages: dict[str, str] = {}
    package_files: dict[str, str] = {}
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) == 2 and fields[0] in {
            "mode",
            "paranoia_level",
            "selected",
            "sha256",
        }:
            if fields[0] in simple or not fields[1]:
                raise EvidenceError("the ModSecurity runtime observation has duplicate fields")
            simple[fields[0]] = fields[1]
        elif len(fields) == 4 and fields[0] == "package":
            name, status, version = fields[1:]
            if name in packages or name not in PACKAGE_VERSIONS or status != "install ok installed":
                raise EvidenceError("the ModSecurity runtime package observation is invalid")
            packages[name] = version
        elif len(fields) == 3 and fields[0] == "file":
            path, digest = fields[1:]
            if (
                path in package_files
                or path not in PACKAGE_FILE_SHA256
                or len(digest) != 64
                or any(character not in "0123456789abcdef" for character in digest)
            ):
                raise EvidenceError("the ModSecurity runtime package-file observation is invalid")
            package_files[path] = digest
        else:
            raise EvidenceError("the ModSecurity runtime observation is malformed")
    expected_simple = {
        "mode": mode,
        "paranoia_level": str(paranoia_level),
        "selected": expected_selected,
        "sha256": expected_config_sha256(mode, paranoia_level=paranoia_level),
    }
    if simple != expected_simple:
        raise EvidenceError("the running ModSecurity mode or configuration differs from the selected one")
    if packages != PACKAGE_VERSIONS:
        raise EvidenceError("the running ModSecurity or CRS package differs from the pinned version")
    if package_files != PACKAGE_FILE_SHA256:
        raise EvidenceError("a running packaged OWASP CRS file differs from the pinned package")
    return {
        "packages": [
            {
                "package": name,
                "declared_version": expected,
                "observed_version": packages[name],
                "snapshot": SNAPSHOT,
            }
            for name, expected in PACKAGE_VERSIONS.items()
        ],
        "package_files": [
            {
                "file": path,
                "expected_sha256": expected,
                "observed_sha256": package_files[path],
            }
            for path, expected in PACKAGE_FILE_SHA256.items()
        ],
        "configuration": {
            "active_file": ACTIVE_CONFIG,
            "selected_file": simple["selected"],
            "expected_sha256": expected_simple["sha256"],
            "observed_sha256": simple["sha256"],
            "matches": True,
            "rule_engine": RULE_ENGINE[mode],
            "audit_log": AUDIT_LOG,
        },
    }


def cursor_probe() -> str:
    """The exact line-aligned byte end of the serial audit file."""

    return (
        f"set -eu; size=$(stat -c %s -- {AUDIT_LOG}); "
        f'if [ "$size" -gt 0 ]; then [ "$(tail -c 1 -- {AUDIT_LOG} | od -An -tu1)" = "  10" ]; fi; '
        'printf "%s\\n" "$size"'
    )


def parse_cursor(text: str) -> int:
    value = text.strip()
    if not value.isdecimal() or len(value) > 20:
        raise EvidenceError("the ModSecurity audit cursor is not a byte offset")
    return int(value)


def live_window_probe(start: int, end: int) -> str:
    """Read exactly one already-closed byte window as strict base64."""

    if (
        not isinstance(start, int)
        or isinstance(start, bool)
        or not isinstance(end, int)
        or isinstance(end, bool)
        or start < 0
        or end < start
        or end - start > MAX_AUDIT_WINDOW
    ):
        raise EvidenceError("the ModSecurity live audit cursor is invalid")
    count = end - start
    return (
        f"set -euo pipefail; size=$(stat -c %s -- {AUDIT_LOG}); "
        f'[ "$size" -ge {end} ]; '
        f"dd if={AUDIT_LOG} iflag=skip_bytes,count_bytes skip={start} count={count} status=none | "
        "base64 -w0; printf '\\n'"
    )


def parse_live_window(text: str, start: int, end: int) -> str:
    """Decode the exact bounded bytes returned by :func:`live_window_probe`."""

    if end < start or end - start > MAX_AUDIT_WINDOW or len(text.encode()) > MAX_AUDIT_WINDOW * 2:
        raise EvidenceError("the ModSecurity live audit window is outside its bound")
    rows = text.splitlines()
    if len(rows) != 1:
        raise EvidenceError("the ModSecurity live audit window is not one base64 row")
    try:
        data = base64.b64decode(rows[0], validate=True)
    except (binascii.Error, ValueError) as error:
        raise EvidenceError("the ModSecurity live audit window is not strict base64") from error
    if len(data) != end - start:
        raise EvidenceError("the ModSecurity live audit window does not match its cursor")
    if data and data[-1:] != b"\n":
        raise EvidenceError("the ModSecurity live audit window ends inside a transaction")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise EvidenceError("the ModSecurity live audit window is not UTF-8") from error


def ordinary_probe(requests: int = ORDINARY_REQUESTS) -> str:
    """A fixed series of ordinary in-range requests whose status and time curl reports."""

    if not isinstance(requests, int) or isinstance(requests, bool) or not 1 <= requests <= 100:
        raise ValueError("ordinary firewall probe count must be from 1 to 100")
    return (
        "set -eu; i=0; "
        f'while [ "$i" -lt {requests} ]; do '
        f"curl --silent --show-error --output /dev/null --connect-timeout 5 --max-time 15 "
        f"--request {PROBE_METHOD} --user-agent '{ORDINARY_USER_AGENT}' "
        f"--write-out '%{{http_code}}\\t%{{time_total}}\\n' http://web{ORDINARY_URI}; "
        "i=$((i + 1)); done"
    )


def parse_ordinary(text: str, requests: int = ORDINARY_REQUESTS) -> dict:
    """Parse curl's bounded status/time rows and return reproducible aggregate cost."""

    if len(text.encode()) > MAX_ORDINARY_OUTPUT:
        raise EvidenceError("the ordinary firewall probe output is too large")
    statuses: dict[str, int] = {}
    durations: list[float] = []
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 2 or len(fields[0]) != 3 or not fields[0].isdigit():
            raise EvidenceError("the ordinary firewall probe output is malformed")
        try:
            duration = float(fields[1])
        except ValueError as error:
            raise EvidenceError("the ordinary firewall probe duration is malformed") from error
        if not 100 <= int(fields[0]) <= 599 or not math.isfinite(duration) or not 0 <= duration <= 15:
            raise EvidenceError("the ordinary firewall probe status or duration is outside its bound")
        statuses[fields[0]] = statuses.get(fields[0], 0) + 1
        durations.append(duration)
    if len(durations) != requests:
        raise EvidenceError(f"the ordinary firewall probe returned {len(durations)} of {requests} rows")
    return {
        "method": PROBE_METHOD,
        "uri": ORDINARY_URI,
        "user_agent": ORDINARY_USER_AGENT,
        "requests": requests,
        "statuses": statuses,
        "total_seconds": round(sum(durations), 6),
        "mean_ms": round(statistics.fmean(durations) * 1000, 3),
        "median_ms": round(statistics.median(durations) * 1000, 3),
        "max_ms": round(max(durations) * 1000, 3),
    }


def activation_canary_request() -> dict:
    """The one fixed request used only to prove the selected stock CRS level is live."""

    return {
        "method": ACTIVATION_CANARY_METHOD,
        "uri": ACTIVATION_CANARY_URI,
        "host": ACTIVATION_CANARY_HOST,
        "user_agent": ACTIVATION_CANARY_USER_AGENT,
        "accept": ACTIVATION_CANARY_ACCEPT,
        "attempts": 1,
    }


def activation_canary_argv() -> list[str]:
    """Exact argv for the single validation request; curl's retry count is explicitly zero."""

    return [
        "curl",
        "--silent",
        "--show-error",
        "--http1.1",
        "--request",
        ACTIVATION_CANARY_METHOD,
        "--header",
        f"Host: {ACTIVATION_CANARY_HOST}",
        "--header",
        f"Accept: {ACTIVATION_CANARY_ACCEPT}",
        "--user-agent",
        ACTIVATION_CANARY_USER_AGENT,
        "--connect-timeout",
        "5",
        "--max-time",
        "15",
        "--retry",
        "0",
        "--output",
        "/dev/null",
        "--dump-header",
        "-",
        "--write-out",
        f"\\n{ACTIVATION_CANARY_STATUS_MARKER}\\t%{{http_code}}\\n",
        f"http://{ACTIVATION_CANARY_HOST}{ACTIVATION_CANARY_URI}",
    ]


def activation_canary_probe() -> str:
    """Shell form of :func:`activation_canary_argv` executed once inside the client."""

    return shlex.join(activation_canary_argv())


def parse_activation_canary_response(text: str) -> dict:
    """Parse one text-mode-normalized HTTP/1.1 header block and curl's separately framed status."""

    if not isinstance(text, str) or len(text.encode()) > MAX_ACTIVATION_CANARY_OUTPUT:
        raise EvidenceError("the web firewall activation canary response exceeded its byte bound")
    marker = f"\n{ACTIVATION_CANARY_STATUS_MARKER}\t"
    if text.count(marker) != 1 or not text.endswith("\n"):
        raise EvidenceError("the web firewall activation canary response framing is invalid")
    header_block, status_row = text.split(marker, 1)
    status_text = status_row[:-1]
    if len(status_text) != 3 or not status_text.isdigit() or not 100 <= int(status_text) <= 599:
        raise EvidenceError("the web firewall activation canary status is invalid")
    # ``execute`` captures text, so Python's universal-newline handling has
    # already normalized curl's CRLF header block to LF before this bounded
    # receipt is retained. Require that one exact normalized shape and reject
    # CRLF or mixed forms instead of pretending the string still holds bytes.
    if "\r" in header_block or not header_block.endswith("\n\n"):
        raise EvidenceError("the web firewall activation canary headers are not a normalized HTTP block")
    lines = header_block[:-2].split("\n")
    status_match = re.fullmatch(r"HTTP/1\.1 ([1-5][0-9]{2}) [^\r\n]+", lines[0] if lines else "")
    if status_match is None or int(status_match.group(1)) != int(status_text):
        raise EvidenceError("the web firewall activation canary response status is contradictory")
    request_ids: list[str] = []
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if (
            not separator
            or not name
            or name.strip() != name
            or not value.startswith(" ")
            or any(ord(character) < 32 for character in value)
        ):
            raise EvidenceError("the web firewall activation canary response header is malformed")
        if name.lower() == REQUEST_ID_HEADER.lower():
            request_ids.append(value.strip())
    if len(request_ids) != 1 or ACTIVATION_CANARY_REQUEST_ID.fullmatch(request_ids[0]) is None:
        raise EvidenceError("the web firewall activation canary has no single valid X-Request-ID")
    return {"status": int(status_text), "request_id": request_ids[0]}


def parse_window(text: str) -> list[dict]:
    """Parse one bounded serial-JSON audit window, rejecting any malformed line."""

    if len(text.encode()) > MAX_AUDIT_WINDOW:
        raise EvidenceError(f"the ModSecurity audit window exceeds {MAX_AUDIT_WINDOW} bytes")
    entries: list[dict] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as error:
            raise EvidenceError(f"ModSecurity audit line {number} is not JSON: {error.msg}") from error
        if not isinstance(entry, dict) or not isinstance(entry.get("transaction"), dict):
            raise EvidenceError(f"ModSecurity audit line {number} has no transaction object")
        entries.append(entry["transaction"])
        if len(entries) > MAX_AUDIT_TRANSACTIONS:
            raise EvidenceError(
                f"the ModSecurity audit window has more than {MAX_AUDIT_TRANSACTIONS} transactions"
            )
    return entries


def audit_window(data: bytes, start: int, end: int) -> str:
    """Return one exact, line-aligned byte window from the retained raw audit file."""

    if len(data) > MAX_AUDIT_FILE:
        raise EvidenceError(f"the ModSecurity audit file exceeds {MAX_AUDIT_FILE} bytes")
    if not isinstance(start, int) or not isinstance(end, int) or start < 0 or end < start or end > len(data):
        raise EvidenceError("the ModSecurity audit cursor is invalid for the retained file")
    if end - start > MAX_AUDIT_WINDOW:
        raise EvidenceError(f"the ModSecurity audit window exceeds {MAX_AUDIT_WINDOW} bytes")
    if start and data[start - 1 : start] != b"\n":
        raise EvidenceError("the ModSecurity audit window does not start after a complete transaction")
    if end > start and data[end - 1 : end] != b"\n":
        raise EvidenceError("the ModSecurity audit window does not end after a complete transaction")
    try:
        return data[start:end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise EvidenceError("the ModSecurity audit window is not UTF-8") from error


def _text(value: object, field: str, *, maximum: int = 2_000) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise EvidenceError(f"ModSecurity transaction {field} is not bounded text")
    return value


def _status(value: object) -> int:
    if isinstance(value, str) and value.isdigit():
        value = int(value)
    if not isinstance(value, int) or isinstance(value, bool) or not 100 <= value <= 599:
        raise EvidenceError("ModSecurity transaction response.http_code is not an HTTP status")
    return value


def _header(headers: object, name: str) -> str | None:
    if not isinstance(headers, dict):
        raise EvidenceError("ModSecurity transaction request.headers is not an object")
    matches = [
        value for key, value in headers.items() if isinstance(key, str) and key.lower() == name.lower()
    ]
    if not matches:
        return None
    if len(matches) != 1 or not isinstance(matches[0], str):
        raise EvidenceError(f"ModSecurity transaction has an invalid {name} header")
    return _text(matches[0], f"request.headers.{name}")


def summary(transaction: dict) -> dict:
    """A secret-free transaction summary suitable for a path's retained block proof."""

    request = transaction.get("request")
    response = transaction.get("response")
    producer = transaction.get("producer")
    messages = transaction.get("messages")
    if not all(isinstance(value, dict) for value in (request, response, producer)):
        raise EvidenceError("ModSecurity transaction lacks request, response or producer fields")
    if not isinstance(messages, list):
        raise EvidenceError("ModSecurity transaction messages is not a list")

    source_ip = _text(transaction.get("client_ip"), "client_ip", maximum=64)
    try:
        source_ip = str(ipaddress.ip_address(source_ip))
    except ValueError as error:
        raise EvidenceError("ModSecurity transaction client_ip is not an IP address") from error
    rule_ids: list[str] = []
    message_summaries: list[dict] = []
    if len(messages) > MAX_MESSAGES:
        raise EvidenceError(f"ModSecurity transaction has more than {MAX_MESSAGES} messages")
    for number, message in enumerate(messages, start=1):
        if not isinstance(message, dict) or not isinstance(message.get("details"), dict):
            raise EvidenceError(f"ModSecurity transaction message {number} has no details object")
        details = message["details"]
        rule_id = details.get("ruleId")
        if isinstance(rule_id, int) and not isinstance(rule_id, bool):
            rule_id = str(rule_id)
        if not isinstance(rule_id, str) or not rule_id.isdigit() or len(rule_id) > 20:
            raise EvidenceError(f"ModSecurity transaction message {number} has no numeric ruleId")
        if rule_id not in rule_ids:
            rule_ids.append(rule_id)
        tags = details.get("tags", [])
        if (
            not isinstance(tags, list)
            or len(tags) > MAX_MESSAGE_TAGS
            or not all(isinstance(tag, str) for tag in tags)
        ):
            raise EvidenceError(f"ModSecurity transaction message {number} has invalid tags")
        message_text = message.get("message")
        if message_text is not None:
            message_text = _text(message_text, f"message {number}")
        severity = details.get("severity")
        if isinstance(severity, int) and not isinstance(severity, bool):
            severity = str(severity)
        if severity is not None and (
            not isinstance(severity, str) or not severity.isdigit() or len(severity) > 3
        ):
            raise EvidenceError(f"ModSecurity transaction message {number} has invalid severity")
        message_summary = {
            "rule_id": rule_id,
            "tags": [_text(tag, f"message {number} tag", maximum=200) for tag in tags],
            "message": message_text,
        }
        if severity is not None:
            message_summary["severity"] = severity
        message_summaries.append(message_summary)

    uri = _text(request.get("uri"), "request.uri")
    components = producer.get("components")
    if (
        not isinstance(components, list)
        or len(components) > MAX_COMPONENTS
        or not all(isinstance(value, str) for value in components)
    ):
        raise EvidenceError("ModSecurity transaction producer.components is not a list of text")
    return {
        "transaction_id": _text(transaction.get("unique_id"), "unique_id", maximum=200),
        "source_ip": source_ip,
        "method": _text(request.get("method"), "request.method", maximum=20),
        "uri": uri,
        "host": _header(request.get("headers"), "Host"),
        "user_agent": _header(request.get("headers"), "User-Agent"),
        "accept": _header(request.get("headers"), "Accept"),
        "status": _status(response.get("http_code")),
        "engine": _text(producer.get("secrules_engine"), "producer.secrules_engine", maximum=40),
        "modsecurity": _text(producer.get("modsecurity"), "producer.modsecurity", maximum=200),
        "connector": _text(producer.get("connector"), "producer.connector", maximum=200),
        "components": [_text(value, "producer.components", maximum=200) for value in components],
        "rule_ids": rule_ids,
        "messages": message_summaries,
    }


def evidence(
    text: str,
    *,
    start: int,
    end: int,
    mode: str,
    source_ip: str,
    uri: str = PROBE_URI,
    method: str = PROBE_METHOD,
    user_agent: str = PROBE_USER_AGENT,
    transaction_id: str | None = None,
) -> dict | None:
    """Return one fresh same-transaction WAF observation, or ``None`` when none matches.

    Matching is the real stock request's source, exact URI, method and User-Agent,
    or its transaction id when the caller has one. A matching transaction with a
    contradictory mode, intervention, status or CRS rule field is an error rather
    than weak proof.
    """

    if mode not in MODES:
        raise EvidenceError(f"unknown web firewall mode: {mode}")
    if not isinstance(start, int) or not isinstance(end, int) or start < 0 or end < start:
        raise EvidenceError("the ModSecurity audit cursor is invalid")
    if end - start > MAX_AUDIT_WINDOW or len(text.encode()) != end - start:
        raise EvidenceError("the ModSecurity audit window does not match its cursor")
    try:
        source_ip = str(ipaddress.ip_address(source_ip))
    except ValueError as error:
        raise EvidenceError("the expected ModSecurity source is not an IP address") from error
    if not uri.startswith("/") or PurePosixPath(uri.split("?", 1)[0]).as_posix() != uri.split("?", 1)[0]:
        raise EvidenceError("the expected ModSecurity URI is not canonical")

    candidates = []
    for raw in parse_window(text):
        found = summary(raw)
        if transaction_id is not None:
            if found["transaction_id"] == transaction_id:
                candidates.append(found)
            continue
        if (
            found["source_ip"] == source_ip
            and found["uri"] == uri
            and found["method"] == method
            and found["user_agent"] == user_agent
        ):
            candidates.append(found)
    if not candidates:
        return None

    expected_engine = OBSERVED_ENGINE[mode]
    interruptions: list[bool] = []
    for found in candidates:
        if (
            found["source_ip"] != source_ip
            or found["uri"] != uri
            or found["method"] != method
            or found["user_agent"] != user_agent
            or found["engine"] != expected_engine
        ):
            raise EvidenceError("the matching ModSecurity transaction contradicts the selected mode")
        required = REQUIRED_RULES.issubset(found["rule_ids"])
        if mode == DETECTION:
            consistent = found["status"] == 200 and required
            interrupted = False
        elif found["status"] == 403 and required:
            consistent = True
            interrupted = True
        else:
            # A blocking run can truthfully continue only when the exact stock
            # request returned normally and neither scanner+threshold pair
            # claims an intervention. RelevantOnly can also retain no matching
            # line at all; that is represented by evidence() returning None.
            consistent = found["status"] == 200 and INBOUND_BLOCK_RULE not in found["rule_ids"]
            interrupted = False
        if not consistent:
            raise EvidenceError("the matching ModSecurity transaction contradicts the selected mode")
        interruptions.append(interrupted)
    if len(set(interruptions)) != 1:
        raise EvidenceError("matching ModSecurity transactions disagree about intervention")
    found = candidates[0]
    return {
        "transaction_id": found["transaction_id"],
        "source_ip": found["source_ip"],
        "method": found["method"],
        "uri": found["uri"],
        "user_agent": found["user_agent"],
        "status": found["status"],
        # JSON audit logs do not invent an interruption field. The same
        # transaction's blocking-evaluation rule and 403 response are the
        # retained positive proof; a retained 200 is explicitly non-disruptive.
        "interrupted": interruptions[0],
        "engine": found["engine"],
        "rule_ids": found["rule_ids"],
        "messages": found["messages"],
        "matching_transactions": len(candidates),
    }


def activation_canary_evidence(
    text: str,
    *,
    start: int,
    end: int,
    source_ip: str,
    request_id: str,
    paranoia_level: int,
) -> dict | None:
    """Prove the PL2-only stock rule fired, or the PL1 negative control stayed unaudited."""

    if paranoia_level not in PARANOIA_LEVELS:
        raise EvidenceError("the web firewall activation canary has an unknown paranoia level")
    if not isinstance(start, int) or not isinstance(end, int) or start < 0 or end < start:
        raise EvidenceError("the web firewall activation canary cursor is invalid")
    if end - start > MAX_AUDIT_WINDOW or len(text.encode()) != end - start:
        raise EvidenceError("the web firewall activation canary window does not match its cursor")
    try:
        source_ip = str(ipaddress.ip_address(source_ip))
    except ValueError as error:
        raise EvidenceError("the web firewall activation canary source is not an IP address") from error
    if not isinstance(request_id, str) or ACTIVATION_CANARY_REQUEST_ID.fullmatch(request_id) is None:
        raise EvidenceError("the web firewall activation canary request id is invalid")

    candidates = []
    for raw in parse_window(text):
        found = summary(raw)
        if found["transaction_id"] == request_id:
            candidates.append(found)
    if paranoia_level == 1:
        if candidates:
            raise EvidenceError("the stock PL1 activation canary unexpectedly has an audit transaction")
        return None
    if len(candidates) != 1:
        raise EvidenceError("the stock PL2 activation canary has no single audit transaction")

    found = candidates[0]
    # The pinned package versions and exact retained CRS files establish the
    # ruleset provenance. ModSecurity 3.0.12 emits the stock component value
    # with a literal trailing quote in its JSON audit log, so retain that
    # bounded raw value but do not use its malformed spelling as level proof.
    if (
        found["source_ip"] != source_ip
        or found["method"] != ACTIVATION_CANARY_METHOD
        or found["uri"] != ACTIVATION_CANARY_URI
        or found["host"] != ACTIVATION_CANARY_HOST
        or found["user_agent"] != ACTIVATION_CANARY_USER_AGENT
        or found["accept"] != ACTIVATION_CANARY_ACCEPT
        or found["status"] != 403
        or found["engine"] != OBSERVED_ENGINE[BLOCKING]
    ):
        raise EvidenceError("the stock PL2 activation canary transaction is contradictory")
    scanner = [item for item in found["messages"] if item["rule_id"] == ACTIVATION_CANARY_RULE]
    threshold = [item for item in found["messages"] if item["rule_id"] == INBOUND_BLOCK_RULE]
    if (
        len(scanner) != 1
        or scanner[0].get("severity") != "2"
        or ACTIVATION_CANARY_TAG not in scanner[0]["tags"]
        or len(threshold) != 1
        or ACTIVATION_CANARY_SCORE not in (threshold[0].get("message") or "")
    ):
        raise EvidenceError("the stock PL2 activation canary lacks its exact CRS rule proof")
    return found


def analyse_activation_canary_receipt(path: Path, canary: dict) -> None:
    """Re-hash and re-parse the retained single-request process receipt."""

    receipt = canary.get("raw_receipt") if isinstance(canary, dict) else None
    if not isinstance(receipt, dict):
        raise EvidenceError("the web firewall activation canary raw receipt is missing")
    data = path.read_bytes()
    if (
        len(data) > MAX_PROBE_RECEIPT
        or receipt.get("raw_file") != ACTIVATION_CANARY_RAW_FILE
        or receipt.get("bytes") != len(data)
        or receipt.get("sha256") != hashlib.sha256(data).hexdigest()
        or receipt.get("bounds")
        != {
            "stdout_bytes": MAX_ACTIVATION_CANARY_OUTPUT,
            "stderr_bytes": MAX_PROBE_STDERR,
            "receipt_bytes": MAX_PROBE_RECEIPT,
        }
    ):
        raise EvidenceError("the web firewall activation canary raw receipt differs from its manifest")
    try:
        raw = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError("the web firewall activation canary raw receipt is malformed") from error
    request = activation_canary_request()
    if (
        not isinstance(raw, dict)
        or set(raw)
        != {
            "argv",
            "command",
            "host",
            "label",
            "request",
            "returncode",
            "source_ip",
            "stderr",
            "stdout",
        }
        or raw.get("label") != ACTIVATION_CANARY_LABEL
        or raw.get("host") != canary.get("host")
        or raw.get("source_ip") != canary.get("source_ip")
        or raw.get("request") != request
        or raw.get("argv") != activation_canary_argv()
        or raw.get("command") != activation_canary_probe()
        or raw.get("returncode") != 0
        or raw.get("stderr") != ""
        or canary.get("request") != request
        or parse_activation_canary_response(raw.get("stdout")) != canary.get("response")
    ):
        raise EvidenceError("the web firewall activation canary raw receipt is contradictory")


def analyse_raw(path: Path, record: dict) -> None:
    """Fill a manifest firewall record from its retained raw audit file."""

    data = path.read_bytes()
    if len(data) > MAX_AUDIT_FILE:
        raise EvidenceError(f"the ModSecurity audit file exceeds {MAX_AUDIT_FILE} bytes")
    record["audit"].update(
        {
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "transactions": len(parse_window(data.decode("utf-8")))
            if len(data) <= MAX_AUDIT_WINDOW
            else None,
        }
    )
    window = record.get("path_window")
    if window is not None:
        start, end = window.get("start"), window.get("end")
        if not isinstance(start, int) or not isinstance(end, int):
            raise EvidenceError("the ModSecurity path window was not closed at the tool boundary")
        text = audit_window(data, start, end)
        window["bytes"] = end - start
        proof = evidence(
            text,
            start=start,
            end=end,
            mode=record["mode"],
            source_ip=window["request"]["source_ip"],
            uri=window["request"]["uri"],
            method=window["request"]["method"],
            user_agent=window["request"]["user_agent"],
        )
        live = window.get("evidence")
        if live is not None and live != proof:
            raise EvidenceError("the retained ModSecurity audit proof differs from the live path proof")
        window["evidence"] = proof
    canary = record.get("activation_canary")
    if record.get("mode") == BLOCKING:
        if not isinstance(canary, dict):
            raise EvidenceError("the blocking web firewall retained no activation canary")
        request = canary.get("request")
        response = canary.get("response")
        window = canary.get("audit_window")
        expected_status = 200 if record.get("paranoia_level") == 1 else 403
        if (
            canary.get("label") != ACTIVATION_CANARY_LABEL
            or canary.get("host") != "client"
            or not isinstance(canary.get("source_ip"), str)
            or request != activation_canary_request()
            or not isinstance(response, dict)
            or response.get("status") != expected_status
            or not isinstance(response.get("request_id"), str)
            or not isinstance(window, dict)
            or window.get("raw_file") != record["audit"]["raw_file"]
            or window.get("line_aligned") is not True
            or window.get("error") is not None
        ):
            raise EvidenceError("the web firewall activation canary manifest is contradictory")
        start, end = window.get("start"), window.get("end")
        if not isinstance(start, int) or not isinstance(end, int):
            raise EvidenceError("the web firewall activation canary window was not closed")
        text = audit_window(data, start, end)
        if window.get("bytes") != end - start:
            raise EvidenceError("the web firewall activation canary window byte count is contradictory")
        proof = activation_canary_evidence(
            text,
            start=start,
            end=end,
            source_ip=canary["source_ip"],
            request_id=response["request_id"],
            paranoia_level=record["paranoia_level"],
        )
        if canary.get("transaction") != proof:
            raise EvidenceError(
                "the retained web firewall activation canary differs from its live transaction"
            )
        canary["transaction"] = proof
    elif canary is not None:
        raise EvidenceError("detection mode unexpectedly retained a web firewall activation canary")


def analyse_config(path: Path, record: dict) -> None:
    """Bind the copied selected configuration to the rendered and runtime digests."""

    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    expected = record["configuration"]["expected_sha256"]
    if digest != expected or record["configuration"].get("observed_sha256") != expected:
        raise EvidenceError("the copied ModSecurity configuration differs from the rendered runtime file")
    record["configuration"]["raw_sha256"] = digest


def analyse_package_files(record: dict, root: Path) -> None:
    """Bind retained CRS package files to both runtime and pinned digests."""

    expected_records = record.get("package_files")
    if not isinstance(expected_records, list) or len(expected_records) != len(PACKAGE_FILE_SHA256):
        raise EvidenceError("the web firewall package-file records are incomplete")
    seen: set[str] = set()
    for item in expected_records:
        path = item.get("file")
        expected = PACKAGE_FILE_SHA256.get(path)
        raw_file = item.get("raw_file")
        expected_raw = f"raw/hosts/{record.get('host')}{path}"
        if (
            expected is None
            or path in seen
            or item.get("expected_sha256") != expected
            or raw_file != expected_raw
        ):
            raise EvidenceError("the web firewall package-file record is invalid")
        seen.add(path)
        data = (root / raw_file).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected or item.get("observed_sha256") != expected:
            raise EvidenceError(f"the retained packaged OWASP CRS file differs from {path}")
        item["raw_sha256"] = digest
    if seen != set(PACKAGE_FILE_SHA256):
        raise EvidenceError("the web firewall package-file records are incomplete")


def markdown(record: dict) -> str:
    """A compact factual summary; the raw audit file remains the source evidence."""

    packages = ", ".join(
        f"{item['package']} {item.get('observed_version') or 'not observed'}" for item in record["packages"]
    )
    probe = record.get("ordinary_request_probe") or {}
    window = record.get("path_window") or {}
    proof = window.get("evidence") or {}
    lines = [
        "### Web firewall",
        "",
        f"Mode: {record['mode']}. Paranoia level: {record['paranoia_level']}. "
        f"Host: {record['host']}. Packages: {packages}.",
        f"Configuration: {record['configuration']['selected_file']} "
        f"({'matched' if record['configuration'].get('matches') else 'not verified'}).",
        f"Raw audit: {record['audit']['raw_file']} ({record['audit'].get('bytes')} bytes).",
        "",
    ]
    if probe:
        lines += [
            f"Ordinary probe: {probe['requests']} requests, statuses {probe['statuses']}, "
            f"median {probe['median_ms']} ms, maximum {probe['max_ms']} ms.",
            "",
        ]
    if proof:
        lines += [
            f"Stock sqlmap request: HTTP {proof['status']}, interrupted {str(proof['interrupted']).lower()}, "
            f"rules {', '.join(proof['rule_ids'])}.",
            "",
        ]
    if record.get("error"):
        lines += [f"Evidence error: {record['error']}", ""]
    return "\n".join(lines)
