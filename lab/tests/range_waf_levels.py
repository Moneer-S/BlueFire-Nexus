"""Independently verify the stock CRS PL1/PL2 comparison from retained raw bytes."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import shlex
import statistics
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import yaml

CASES = {
    "ssh-waf-pl1": ("ssh", 1),
    "shop-waf-pl1": ("shop", 1),
    "ssh-waf-pl2": ("ssh", 2),
    "shop-waf-pl2": ("shop", 2),
}
SNAPSHOT = "20261120T000000Z"
ACTIVE_CONFIG = "/etc/nginx/bluefire-modsecurity.conf"
AUDIT_LOG = "/var/log/modsecurity/audit.json"
CONFIGS = {
    1: "/etc/nginx/bluefire-modsecurity-blocking.conf",
    2: "/etc/nginx/bluefire-modsecurity-blocking-pl2.conf",
}
PL2_ACTION = 'SecAction "id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=2"'
PACKAGE_VERSIONS = {
    "libnginx-mod-http-modsecurity": "1.0.3-1build3",
    "modsecurity-crs": "3.3.5-2",
}
PACKAGE_SHA256 = {
    "/etc/modsecurity/crs/crs-setup.conf": "bf702cca7e5078eaef50a86084d43582634470e883f133acd966539352fee589",  # pragma: allowlist secret
    "/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf": "76930665d3543d09edfba45be58395dce26e75dbd36cd54159fe793f6692b9a9",  # pragma: allowlist secret
    "/etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf": "b3bbd3f8e26035eeb4f32f5a331794bb5235cb08e594beb9f80a8829e5167b9a",  # pragma: allowlist secret
    "/usr/share/modsecurity-crs/rules/REQUEST-901-INITIALIZATION.conf": "e548d4b1e5080874fb6bd08030a8426d5ee2b8ddf6ab9f4a7d8a9820b40447bf",  # pragma: allowlist secret
    "/usr/share/modsecurity-crs/rules/REQUEST-913-SCANNER-DETECTION.conf": "230b56a9447066e822587bb3cc3abedb8b8b3ec43467edee3bae6d22efe41241",  # pragma: allowlist secret
    "/usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf": "c173d4e4e2d456ea1a7b6254502d607b4e5a5728022468ca8328510299fab9fe",  # pragma: allowlist secret
}
RUNTIME_FILE = Path("raw/response/web-firewall/runtime.json")
RUNTIME_BOUNDS = {
    "stdout_bytes": 16 * 1024,
    "stderr_bytes": 4 * 1024,
    "receipt_bytes": 64 * 1024,
}
MAX_CONFIG = 64 * 1024
MAX_PACKAGE_FILE = 4 * 1024 * 1024
MAX_AUDIT = 64 * 1024 * 1024
MAX_AUDIT_TRANSACTIONS = 4096
MAX_MESSAGES = 256
MAX_STEP_FILE = 8 * 1024 * 1024
SSH = ("s01", "s02", "s03", "s04", "s05a", "s05b", "s06", "s07", "s08", "s09", "s10")
SHOP = ("t01", "t02", "t03", "t04", "t05a", "t05b", "t06", "t07", "t08", "t09", "t10")
PROBE_URI = "/search.php?q=Blue%20mug"
PROBE_USER_AGENT = "sqlmap/1.8.4#stable (https://sqlmap.org)"
SCANNER_RULE = "913100"
BLOCK_RULE = "949110"
SQLMAP_PUBLISHED_ARGV = (
    "sqlmap",
    "-u",
    "http://web/search.php?q=Blue%20mug",
    "--batch",
    "--non-interactive",
    "--ignore-stdin",
    "--ignore-proxy",
    "--output-dir",
    "/run/bluefire/sqlmap",
    "--dump",
    "-T",
    "staff",
)
SQLMAP_LAUNCH_ARGV = (
    "sh",
    "-c",
    'exec "$@" >/dev/null 2>&1',
    "bluefire-sqlmap",
    *SQLMAP_PUBLISHED_ARGV,
)
SQLMAP_TOOL_RECORD = {
    "package": "sqlmap",
    "host": "attacker",
    "declared_version": "1.8.4-1",
    "observed_version": "1.8.4-1",
    "snapshot": SNAPSHOT,
}
SPEC_SHA256 = "9aa0a798b7be5ae1974bd0dfa846d68775f92596a9de3d7279c239c0171eebcd"  # pragma: allowlist secret
SPEC_FILE = "range-one.yaml"
ORDINARY_PROBE_FILE = Path("raw/response/web-firewall/ordinary-request-probe.json")
ORDINARY_PROBE_BOUNDS = {
    "stdout_bytes": 32 * 1024,
    "stderr_bytes": 4 * 1024,
    "receipt_bytes": 64 * 1024,
}
ORDINARY_PROBE_USER_AGENT = "bluefire-ordinary-firewall-probe/1"
ORDINARY_REQUESTS = 20
ACTIVATION_LABEL = "stock-crs-pl2-activation"
ACTIVATION_FILE = Path("raw/response/web-firewall/activation-canary.json")
ACTIVATION_BOUNDS = {
    "stdout_bytes": 16 * 1024,
    "stderr_bytes": 4 * 1024,
    "receipt_bytes": 64 * 1024,
}
ACTIVATION_REQUEST = {
    "method": "GET",
    "uri": "/",
    "host": "web",
    "user_agent": "python-requests/2.31.0",
    "accept": "*/*",
    "attempts": 1,
}
ACTIVATION_ARGV = (
    "curl",
    "--silent",
    "--show-error",
    "--http1.1",
    "--request",
    "GET",
    "--header",
    "Host: web",
    "--header",
    "Accept: */*",
    "--user-agent",
    "python-requests/2.31.0",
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
    "\\nBLUEFIRE_HTTP_STATUS\\t%{http_code}\\n",
    "http://web/",
)
ACTIVATION_REQUEST_ID = re.compile(r"[0-9a-f]{32}")
ACTIVATION_RULE = "913101"
ACTIVATION_RULE_MESSAGE = "Found User-Agent associated with scripting/generic HTTP client"
ACTIVATION_TAG = "paranoia-level/2"
ACTIVATION_SCORE = "Total Score: 5"
ORDINARY_HOSTS = ("client", "web", "build", "db")
BROWSE_PATHS = ("/", "/?item=1", "/?item=2", "/?item=3", "/cart", "/missing")
JOB_CONTRACTS = {
    "browse": ("client", "ops", "http"),
    "admin": ("client", "ops", "ssh"),
    "mistyped-admin": ("client", "ops", "ssh"),
    "cache": ("web", "www-data", "cron"),
    "build": ("build", "ci", "cron"),
    "monitor": ("build", "monitor", "monitor"),
    "offsite-backup": ("web", "shoparchive", "upload"),
    "staff1-login": ("client", "staff1", "ssh"),
    "staff2-login": ("client", "staff2", "ssh"),
    "staff3-login": ("client", "staff3", "ssh"),
    "backup": ("db", "root", "cron"),
}
SSH_JOBS = {
    "admin": ("ops", "publickey"),
    "mistyped-admin": ("siteadmin", "password"),
    "staff1-login": ("staff1", "publickey"),
    "staff2-login": ("staff2", "publickey"),
    "staff3-login": ("staff3", "publickey"),
}
CRON_JOBS = ("cache", "build", "offsite-backup", "backup")
COUNTED_FROM = {
    "browse": "web: /var/log/nginx/access.log",
    "admin": "web: /var/log/auth.log",
    "mistyped-admin": "web: /var/log/auth.log",
    "cache": "web: /var/log/snoopy.log",
    "build": "build: /var/log/snoopy.log",
    "monitor": "build: /run/bluefire/job-monitor/output",
    "offsite-backup": "inet: /var/log/inet/access.log",
    "staff1-login": "web: /var/log/auth.log",
    "staff2-login": "web: /var/log/auth.log",
    "staff3-login": "web: /var/log/auth.log",
    "backup": "db: /var/log/snoopy.log",
}
ACCESS = re.compile(
    r"^(?P<source>\S+) - - \[(?P<when>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<uri>\S+) HTTP/[0-9.]+" '
    r'(?P<status>[0-9]{3}) \S+ "[^"]*" "(?P<user_agent>[^"]*)"$'
)
BROWSE_USER_AGENT = re.compile(r"curl/[A-Za-z0-9][A-Za-z0-9._+~-]{0,79}$")
SNOOPY = re.compile(r"^(?P<when>\S+) \S+ snoopy\[[0-9]+\]: \[.* tag:(?P<tag>\S*)\]: (?P<command>.*)$")
INET = re.compile(
    r"^(?P<source>\S+) (?P<method>GET|POST) (?P<path>\S+) "
    r"(?P<status>[0-9]{3}) (?P<when>[0-9]+(?:\.[0-9]+)?)$"
)
MONITOR_SUCCESS = re.compile(
    r"^Connection to (?P<target>web|db) \([^)]*\) (?P<port>[0-9]+) "
    r"port \[[^]]+\] succeeded!$"
)
MAX_SPEC = 512 * 1024
MAX_ACTIVITY_LOG = 64 * 1024 * 1024
MAX_AUTH_LOG = 32 * 1024 * 1024
MAX_MONITOR_OUTPUT = 2 * 1024 * 1024
MAX_STATE = 1024
MAX_UPLOAD_INDEX = 1024 * 1024
MAX_UPLOAD = 64 * 1024 * 1024
MAX_UPLOAD_TOTAL = 128 * 1024 * 1024
MAX_UPLOADS = 64


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def raw_path(run: Path, reference: object, expected: Path) -> Path:
    need(reference == expected.as_posix(), f"raw reference differs from {expected.as_posix()}")
    root = run.resolve()
    found = (run / expected).resolve()
    need(found.is_relative_to(root), "raw reference leaves the run folder")
    return found


def raw_bytes(run: Path, reference: object, expected: Path, maximum: int) -> bytes:
    data = raw_path(run, reference, expected).read_bytes()
    need(len(data) <= maximum, f"{expected.as_posix()} exceeded its byte bound")
    return data


def copy_ok(value: object, label: str) -> None:
    need(
        isinstance(value, dict)
        and value.get("copied") is True
        and not value.get("refused")
        and not value.get("error"),
        f"the {label} was not copied as one regular file",
    )


def config_bytes(level: int) -> bytes:
    need(level in CONFIGS and type(level) is int, "the WAF paranoia level is not 1 or 2")
    rendered = """\
# The range's web firewall: Ubuntu's ModSecurity nginx module and packaged OWASP CRS.
# Request and response bodies are deliberately absent from the retained audit parts.
Include /etc/nginx/modsecurity.conf
SecRuleEngine On
SecStatusEngine Off
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABFHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog /var/log/modsecurity/audit.json
# Ubuntu's Apache loader uses IncludeOptional, which this nginx module rejects.
# These four package files are the same ordered loader entries, all present in the pinned package.
Include /etc/modsecurity/crs/crs-setup.conf
Include /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
Include /usr/share/modsecurity-crs/rules/*.conf
Include /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
"""
    if level == 2:
        setup = "Include /etc/modsecurity/crs/crs-setup.conf\n"
        rendered = rendered.replace(setup, setup + PL2_ACTION + "\n", 1)
    return rendered.encode()


def receipt(
    run: Path,
    metadata: object,
    expected: Path,
    bounds: dict[str, int],
) -> dict:
    need(
        isinstance(metadata, dict) and set(metadata) == {"raw_file", "bytes", "sha256", "bounds"},
        f"the {expected.name} receipt metadata differs",
    )
    need(metadata.get("bounds") == bounds, f"the {expected.name} receipt bounds differ")
    data = raw_bytes(run, metadata.get("raw_file"), expected, bounds["receipt_bytes"])
    need(
        metadata.get("bytes") == len(data) and metadata.get("sha256") == sha256(data),
        f"the {expected.name} receipt metadata differs from its raw bytes",
    )
    try:
        text = data.decode("utf-8")
        document = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"the {expected.name} receipt is not UTF-8 JSON") from error
    need(
        text == json.dumps(document, indent=2, sort_keys=True) + "\n",
        f"the {expected.name} receipt is not canonical JSON",
    )
    need(
        isinstance(document, dict)
        and set(document) == {"returncode", "stdout", "stderr"}
        and type(document.get("returncode")) is int
        and isinstance(document.get("stdout"), str)
        and isinstance(document.get("stderr"), str),
        f"the {expected.name} receipt fields are malformed",
    )
    need(
        len(document["stdout"].encode()) <= bounds["stdout_bytes"]
        and len(document["stderr"].encode()) <= bounds["stderr_bytes"],
        f"the {expected.name} receipt output exceeded its bound",
    )
    need(
        document["returncode"] == 0 and document["stderr"] == "",
        f"the {expected.name} probe did not finish cleanly",
    )
    return document


def activation_response(text: object) -> dict:
    need(
        isinstance(text, str) and len(text.encode()) <= ACTIVATION_BOUNDS["stdout_bytes"],
        "the activation canary response exceeded its byte bound",
    )
    marker = "\nBLUEFIRE_HTTP_STATUS\t"
    need(text.count(marker) == 1 and text.endswith("\n"), "the activation canary response framing differs")
    header_block, status_row = text.split(marker, 1)
    status_text = status_row[:-1]
    need(
        len(status_text) == 3 and status_text.isdigit() and 100 <= int(status_text) <= 599,
        "the activation canary status is invalid",
    )
    # The range records the subprocess in text mode, so Python has already
    # normalized curl's CRLF headers to LF before writing this JSON receipt.
    # Accept exactly that retained shape and reject CRLF or mixed framing.
    need(
        "\r" not in header_block and header_block.endswith("\n\n"),
        "the activation canary response is not one normalized header block",
    )
    lines = header_block[:-2].split("\n")
    status = re.fullmatch(r"HTTP/1\.1 ([1-5][0-9]{2}) [^\r\n]+", lines[0] if lines else "")
    need(
        status is not None and int(status.group(1)) == int(status_text),
        "the activation canary response statuses contradict each other",
    )
    request_ids = []
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        need(
            bool(separator)
            and bool(name)
            and name.strip() == name
            and value.startswith(" ")
            and all(ord(character) >= 32 for character in value),
            "the activation canary response header is malformed",
        )
        if name.lower() == "x-request-id":
            request_ids.append(value.strip())
    need(
        len(request_ids) == 1 and ACTIVATION_REQUEST_ID.fullmatch(request_ids[0]) is not None,
        "the activation canary has no single valid X-Request-ID",
    )
    return {"status": int(status_text), "request_id": request_ids[0]}


def activation_receipt(run: Path, metadata: object, source_ip: str) -> dict:
    need(
        isinstance(metadata, dict) and set(metadata) == {"raw_file", "bytes", "sha256", "bounds"},
        "the activation canary receipt metadata differs",
    )
    need(metadata.get("bounds") == ACTIVATION_BOUNDS, "the activation canary receipt bounds differ")
    data = raw_bytes(
        run,
        metadata.get("raw_file"),
        ACTIVATION_FILE,
        ACTIVATION_BOUNDS["receipt_bytes"],
    )
    need(
        metadata.get("bytes") == len(data) and metadata.get("sha256") == sha256(data),
        "the activation canary receipt metadata differs from its raw bytes",
    )
    try:
        text = data.decode("utf-8")
        document = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("the activation canary receipt is not UTF-8 JSON") from error
    need(
        text == json.dumps(document, indent=2, sort_keys=True) + "\n",
        "the activation canary receipt is not canonical JSON",
    )
    need(
        isinstance(document, dict)
        and set(document)
        == {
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
        and type(document.get("returncode")) is int
        and isinstance(document.get("stderr"), str)
        and isinstance(document.get("stdout"), str),
        "the activation canary receipt fields are malformed",
    )
    need(
        len(document["stdout"].encode()) <= ACTIVATION_BOUNDS["stdout_bytes"]
        and len(document["stderr"].encode()) <= ACTIVATION_BOUNDS["stderr_bytes"],
        "the activation canary receipt output exceeded its bound",
    )
    need(
        document.get("label") == ACTIVATION_LABEL
        and document.get("host") == "client"
        and document.get("source_ip") == source_ip
        and document.get("request") == ACTIVATION_REQUEST
        and document.get("argv") == list(ACTIVATION_ARGV)
        and document.get("command") == shlex.join(ACTIVATION_ARGV)
        and document.get("returncode") == 0
        and document.get("stderr") == "",
        "the activation canary receipt differs from the fixed one-attempt request",
    )
    return activation_response(document["stdout"])


def expected_runtime(level: int, config_sha256: str) -> str:
    lines = [
        "mode\tblocking",
        f"paranoia_level\t{level}",
        f"selected\t{CONFIGS[level]}",
        f"sha256\t{config_sha256}",
    ]
    lines.extend(f"file\t{path}\t{digest}" for path, digest in PACKAGE_SHA256.items())
    lines.extend(
        f"package\t{name}\tinstall ok installed\t{version}" for name, version in PACKAGE_VERSIONS.items()
    )
    return "\n".join(lines) + "\n"


def verify_supply(manifest: dict, run: Path, level: int) -> dict:
    record = manifest.get("web_firewall")
    need(isinstance(record, dict), "the web firewall record is absent")
    need(
        record.get("host") == "web"
        and record.get("mode") == "blocking"
        and record.get("paranoia_level") == level
        and record.get("snapshot") == SNAPSHOT,
        "the selected WAF identity differs from the isolated comparison",
    )

    selected = CONFIGS[level]
    expected_config = config_bytes(level)
    config_sha = sha256(expected_config)
    configuration = record.get("configuration")
    expected_raw = Path("raw/hosts/web") / selected.removeprefix("/")
    need(isinstance(configuration, dict), "the selected WAF configuration record is absent")
    copy_ok(configuration.get("copy"), "selected WAF configuration")
    observed_config = raw_bytes(run, configuration.get("raw_file"), expected_raw, MAX_CONFIG)
    need(observed_config == expected_config, "the selected WAF configuration bytes differ")
    need(
        configuration.get("active_file") == ACTIVE_CONFIG
        and configuration.get("selected_file") == selected
        and configuration.get("expected_sha256") == config_sha
        and configuration.get("observed_sha256") == config_sha
        and configuration.get("raw_sha256") == config_sha
        and configuration.get("matches") is True
        and configuration.get("rule_engine") == "On"
        and configuration.get("audit_log") == AUDIT_LOG,
        "the selected WAF configuration metadata differs from its raw bytes",
    )

    packages = record.get("packages")
    need(isinstance(packages, list) and len(packages) == len(PACKAGE_VERSIONS), "package pins differ")
    observed_versions = {}
    for item in packages:
        need(isinstance(item, dict), "a WAF package record is malformed")
        name = item.get("package")
        need(name in PACKAGE_VERSIONS and name not in observed_versions, "a WAF package is extra or repeated")
        need(
            item.get("declared_version") == PACKAGE_VERSIONS[name]
            and item.get("observed_version") == PACKAGE_VERSIONS[name]
            and item.get("snapshot") == SNAPSHOT,
            f"the {name} package pin differs",
        )
        observed_versions[name] = item.get("observed_version")
    need(observed_versions == PACKAGE_VERSIONS, "the WAF package inventory is incomplete")

    package_files = record.get("package_files")
    need(
        isinstance(package_files, list) and len(package_files) == len(PACKAGE_SHA256),
        "the CRS package-file inventory is incomplete",
    )
    seen = set()
    for item in package_files:
        need(isinstance(item, dict), "a CRS package-file record is malformed")
        path = item.get("file")
        need(path in PACKAGE_SHA256 and path not in seen, "a CRS package file is extra or repeated")
        seen.add(path)
        digest = PACKAGE_SHA256[path]
        expected_file = Path("raw/hosts/web") / path.removeprefix("/")
        copy_ok(item.get("copy"), f"CRS package file {path}")
        data = raw_bytes(run, item.get("raw_file"), expected_file, MAX_PACKAGE_FILE)
        need(sha256(data) == digest, f"the retained CRS package file differs from {path}")
        need(
            item.get("expected_sha256") == digest
            and item.get("observed_sha256") == digest
            and item.get("raw_sha256") == digest,
            f"the CRS package-file hashes differ for {path}",
        )
    need(seen == set(PACKAGE_SHA256), "the CRS package-file inventory is incomplete")

    runtime = receipt(run, record.get("runtime_receipt"), RUNTIME_FILE, RUNTIME_BOUNDS)
    need(
        runtime["stdout"] == expected_runtime(level, config_sha),
        "the raw active WAF selection or package observation differs",
    )
    need(record.get("verified") is True and record.get("error") is None, "the WAF evidence did not verify")
    return {
        "paranoia_level": level,
        "selected_file": selected,
        "configuration_sha256": config_sha,
        "packages": observed_versions,
        "integrity": {
            "matched_rule_files": len(seen),
        },
        "runtime_raw": RUNTIME_FILE.as_posix(),
    }


def ip_address(value: object, why: str) -> str:
    need(isinstance(value, str), why)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise ValueError(why) from error


def header(headers: object, name: str) -> str | None:
    need(isinstance(headers, dict), "a WAF transaction has malformed request headers")
    values = [value for key, value in headers.items() if str(key).lower() == name.lower()]
    need(len(values) <= 1 and all(isinstance(value, str) for value in values), f"invalid {name} header")
    return values[0] if values else None


def transaction_summary(transaction: object) -> dict:
    need(isinstance(transaction, dict), "an audit transaction is not an object")
    request = transaction.get("request")
    response = transaction.get("response")
    producer = transaction.get("producer")
    messages = transaction.get("messages")
    need(
        isinstance(request, dict)
        and isinstance(response, dict)
        and isinstance(producer, dict)
        and isinstance(messages, list)
        and len(messages) <= MAX_MESSAGES,
        "an audit transaction lacks bounded request, response, producer, or messages",
    )
    rule_ids = []
    message_summaries = []
    for message in messages:
        need(
            isinstance(message, dict) and isinstance(message.get("details"), dict), "audit message malformed"
        )
        details = message["details"]
        rule_id = details.get("ruleId")
        if isinstance(rule_id, int) and not isinstance(rule_id, bool):
            rule_id = str(rule_id)
        need(isinstance(rule_id, str) and rule_id.isdecimal(), "an audit message has no numeric rule id")
        tags = details.get("tags", [])
        need(
            isinstance(tags, list)
            and len(tags) <= 64
            and all(isinstance(tag, str) and len(tag) <= 200 for tag in tags),
            "an audit message has malformed tags",
        )
        message_text = message.get("message")
        need(
            message_text is None or isinstance(message_text, str) and len(message_text) <= 2000,
            "an audit message text is malformed",
        )
        if rule_id not in rule_ids:
            rule_ids.append(rule_id)
        severity = details.get("severity")
        if isinstance(severity, int) and not isinstance(severity, bool):
            severity = str(severity)
        need(
            severity is None or isinstance(severity, str) and severity.isdecimal() and len(severity) <= 3,
            "an audit message has invalid severity",
        )
        summary = {"rule_id": rule_id, "tags": tags, "message": message_text}
        if severity is not None:
            summary["severity"] = severity
        message_summaries.append(summary)
    status = response.get("http_code")
    if isinstance(status, str) and status.isdecimal():
        status = int(status)
    need(type(status) is int and 100 <= status <= 599, "an audit transaction has invalid HTTP status")
    for field in ("unique_id",):
        need(
            isinstance(transaction.get(field), str) and transaction[field], f"audit transaction lacks {field}"
        )
    need(
        isinstance(request.get("method"), str)
        and isinstance(request.get("uri"), str)
        and isinstance(producer.get("secrules_engine"), str),
        "an audit transaction identity is malformed",
    )
    return {
        "transaction_id": transaction["unique_id"],
        "source_ip": ip_address(transaction.get("client_ip"), "an audit source address is malformed"),
        "method": request["method"],
        "uri": request["uri"],
        "user_agent": header(request.get("headers"), "User-Agent"),
        "status": status,
        "engine": producer["secrules_engine"],
        "rule_ids": rule_ids,
        "messages": message_summaries,
    }


def canary_transaction_summary(transaction: object) -> dict:
    """Reconstruct the producer's bounded summary from one raw audit transaction."""

    summary = transaction_summary(transaction)
    need(isinstance(transaction, dict), "the activation canary transaction is not an object")
    request = transaction.get("request")
    producer = transaction.get("producer")
    raw_messages = transaction.get("messages")
    need(
        isinstance(request, dict) and isinstance(producer, dict) and isinstance(raw_messages, list),
        "the activation canary transaction fields are malformed",
    )
    components = producer.get("components")
    need(
        isinstance(components, list)
        and len(components) <= 64
        and all(
            isinstance(component, str)
            and component
            and len(component) <= 200
            and all(ord(character) >= 32 for character in component)
            for component in components
        ),
        "the activation canary producer components are malformed",
    )
    for name in ("modsecurity", "connector"):
        value = producer.get(name)
        need(
            isinstance(value, str)
            and value
            and len(value) <= 200
            and all(ord(character) >= 32 for character in value),
            f"the activation canary producer {name} is malformed",
        )
    return {
        "transaction_id": summary["transaction_id"],
        "source_ip": summary["source_ip"],
        "method": summary["method"],
        "uri": summary["uri"],
        "host": header(request.get("headers"), "Host"),
        "user_agent": summary["user_agent"],
        "accept": header(request.get("headers"), "Accept"),
        "status": summary["status"],
        "engine": summary["engine"],
        "modsecurity": producer["modsecurity"],
        "connector": producer["connector"],
        "components": components,
        "rule_ids": summary["rule_ids"],
        "messages": summary["messages"],
    }


def audit_transactions(data: bytes) -> list[dict]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("the retained WAF audit is not UTF-8") from error
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"WAF audit line {number} is not JSON") from error
        need(
            isinstance(entry, dict) and "transaction" in entry, f"WAF audit line {number} has no transaction"
        )
        found.append(transaction_summary(entry["transaction"]))
        need(len(found) <= MAX_AUDIT_TRANSACTIONS, "the retained WAF audit has too many transactions")
    return found


def retained_audit(record: dict, run: Path) -> tuple[bytes, list[dict]]:
    audit = record.get("audit")
    need(isinstance(audit, dict), "the retained WAF audit record is absent")
    need(audit.get("file") == AUDIT_LOG, "the WAF audit source path differs")
    copy_ok(audit.get("copy"), "WAF audit")
    expected = Path("raw/hosts/web/var/log/modsecurity/audit.json")
    data = raw_bytes(run, audit.get("raw_file"), expected, MAX_AUDIT)
    need(
        audit.get("bytes") == len(data) and audit.get("sha256") == sha256(data),
        "the WAF audit metadata differs from its raw bytes",
    )
    transactions = audit_transactions(data)
    if len(data) <= 8 * 1024 * 1024:
        need(audit.get("transactions") == len(transactions), "the WAF audit transaction count differs")
    else:
        need(audit.get("transactions") is None, "an unbounded WAF audit transaction count was trusted")
    return data, transactions


def verify_published_tool(manifest: dict) -> None:
    need(
        manifest.get("tools") == [SQLMAP_TOOL_RECORD],
        "the observed published sqlmap package differs from the pinned tool",
    )


def step_receipt(manifest: dict, run: Path, step: dict) -> dict:
    identifier = step.get("id")
    need(identifier == "t01", "the WAF request is not t01")
    need(
        step.get("tool") == "sqlmap"
        and step.get("host") == "attacker"
        and step.get("to") == ["web"]
        and step.get("account") == "root"
        and step.get("workdir") == "/tmp"
        and step.get("args") == {"url": "http://web/search.php?q=Blue%20mug", "table": "staff"}
        and step.get("timeout") == 1200
        and step.get("cleanup") == "none"
        and step.get("expect") == []
        and step.get("argv") == list(SQLMAP_PUBLISHED_ARGV)
        and step.get("launch_argv") == list(SQLMAP_LAUNCH_ARGV)
        and step.get("launcher") == {"host": "attacker", "account": "root"},
        "the retained t01 declaration differs from the closed sqlmap contract",
    )
    attacker = (manifest.get("containers") or {}).get("attacker") or {}
    container_id = attacker.get("id")
    need(
        isinstance(container_id, str) and re.fullmatch(r"[0-9a-f]{64}", container_id) is not None,
        "the t01 launcher has no observed container id",
    )
    folder = Path("raw/steps/t01")
    check_data = raw_bytes(run, (folder / "check.txt").as_posix(), folder / "check.txt", 256 * 1024)
    try:
        check_text = check_data.decode("utf-8")
        check = json.loads(check_text)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("the raw t01 effect check is not UTF-8 JSON") from error
    need(check_text == json.dumps(check, indent=2) + "\n", "the raw t01 effect check is not canonical")
    need(check == step.get("check"), "the path t01 effect differs from its raw check")
    expected_command = (
        "docker",
        "exec",
        "--user",
        "root",
        "--workdir",
        "/tmp",
        "--env",
        "HOME=/root",
        "--env",
        "USER=root",
        "--env",
        "LOGNAME=root",
        "--env",
        "BLUEFIRE_TAG=step:t01",
        container_id,
        *SQLMAP_LAUNCH_ARGV,
    )
    command_data = raw_bytes(run, (folder / "command").as_posix(), folder / "command", MAX_STEP_FILE)
    try:
        command_text = command_data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("the raw t01 command is not UTF-8") from error
    need(
        command_text == shlex.join(expected_command) + "\n",
        "the raw t01 command differs from the closed sqlmap launch",
    )
    files = {}
    for name in ("command", "stdout", "stderr"):
        relative = folder / name
        data = raw_bytes(run, relative.as_posix(), relative, MAX_STEP_FILE)
        files[name] = {"bytes": len(data), "sha256": sha256(data)}
    return {
        "raw": folder.as_posix(),
        "argv": list(SQLMAP_PUBLISHED_ARGV),
        "launch_argv": list(SQLMAP_LAUNCH_ARGV),
        "files": files,
    }


def window_transactions(data: bytes, window: dict) -> list[dict]:
    start, end = window.get("start"), window.get("end")
    need(
        type(start) is int
        and type(end) is int
        and 0 <= start <= end <= len(data)
        and end - start <= 8 * 1024 * 1024,
        "the t01 WAF audit window is outside its bound",
    )
    need(window.get("bytes") == end - start, "the t01 WAF audit window byte count differs")
    need(start == 0 or data[start - 1 : start] == b"\n", "the t01 WAF window starts inside a transaction")
    need(end == start or data[end - 1 : end] == b"\n", "the t01 WAF window ends inside a transaction")
    return audit_transactions(data[start:end])


def activation_window_transactions(data: bytes, window: dict) -> list[dict]:
    start, end = window.get("start"), window.get("end")
    need(
        type(start) is int
        and type(end) is int
        and 0 <= start <= end <= len(data)
        and end - start <= 8 * 1024 * 1024,
        "the activation canary audit window is outside its bound",
    )
    need(window.get("bytes") == end - start, "the activation canary audit byte count differs")
    need(
        start == 0 or data[start - 1 : start] == b"\n",
        "the activation canary audit window starts inside a transaction",
    )
    need(
        end == start or data[end - 1 : end] == b"\n",
        "the activation canary audit window ends inside a transaction",
    )
    try:
        text = data[start:end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("the activation canary audit window is not UTF-8") from error
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"activation canary audit line {number} is not JSON") from error
        need(
            isinstance(entry, dict) and isinstance(entry.get("transaction"), dict),
            f"activation canary audit line {number} has no transaction",
        )
        found.append(canary_transaction_summary(entry["transaction"]))
        need(
            len(found) <= MAX_AUDIT_TRANSACTIONS,
            "the activation canary audit window has too many transactions",
        )
    return found


def activation_canary(
    manifest: dict,
    record: dict,
    audit_data: bytes,
    transactions: list[dict],
    run: Path,
    level: int,
) -> dict:
    canary = record.get("activation_canary")
    need(
        isinstance(canary, dict)
        and set(canary)
        == {
            "label",
            "host",
            "source_ip",
            "request",
            "response",
            "audit_window",
            "transaction",
            "raw_receipt",
            "error",
        },
        "the activation canary manifest is absent or malformed",
    )
    client = ((manifest.get("containers") or {}).get("client") or {}).get("addresses") or {}
    source_ip = ip_address(client.get("edge"), "the activation canary client address is absent")
    need(
        canary.get("label") == ACTIVATION_LABEL
        and canary.get("host") == "client"
        and canary.get("source_ip") == source_ip
        and canary.get("request") == ACTIVATION_REQUEST
        and canary.get("error") is None,
        "the activation canary manifest differs from the fixed request",
    )
    response = activation_receipt(run, canary.get("raw_receipt"), source_ip)
    expected_status = 200 if level == 1 else 403
    need(
        response == canary.get("response") and response["status"] == expected_status,
        "the activation canary raw response differs from the selected stock level",
    )

    window = canary.get("audit_window")
    expected_audit = Path("raw/hosts/web/var/log/modsecurity/audit.json").as_posix()
    need(
        isinstance(window, dict)
        and set(window) == {"raw_file", "start", "end", "bytes", "line_aligned", "error"}
        and window.get("raw_file") == expected_audit
        and window.get("raw_file") == (record.get("audit") or {}).get("raw_file")
        and window.get("line_aligned") is True
        and window.get("error") is None,
        "the activation canary audit window metadata differs",
    )
    path_window = record.get("path_window")
    if path_window is not None:
        need(
            isinstance(path_window, dict)
            and type(path_window.get("end")) is int
            and type(window.get("start")) is int
            and window["start"] >= path_window["end"],
            "the activation canary overlaps or precedes the measured path window",
        )
    observed = activation_window_transactions(audit_data, window)
    request_id = response["request_id"]
    matching_id = [item for item in observed if item["transaction_id"] == request_id]
    matching_identity = [
        item
        for item in observed
        if item["source_ip"] == source_ip
        and item["method"] == ACTIVATION_REQUEST["method"]
        and item["uri"] == ACTIVATION_REQUEST["uri"]
        and item["user_agent"] == ACTIVATION_REQUEST["user_agent"]
    ]
    all_matching_ids = [item for item in transactions if item["transaction_id"] == request_id]
    if level == 1:
        need(
            not matching_id and not matching_identity and not all_matching_ids,
            "the stock PL1 activation canary unexpectedly retained an audit transaction",
        )
        need(canary.get("transaction") is None, "the stock PL1 activation canary fabricated a transaction")
        proof = None
    else:
        need(
            len(matching_id) == 1 and matching_identity == matching_id and len(all_matching_ids) == 1,
            "the stock PL2 activation canary has no single matching audit transaction",
        )
        proof = matching_id[0]
        need(
            canary.get("transaction") == proof,
            "the activation canary manifest summary differs from the raw audit transaction",
        )
        # Package versions and the six retained CRS/config files establish
        # stock provenance. Keep producer.components bounded and retained,
        # but do not treat its malformed trailing-quote spelling as level
        # evidence; the exact rule, tag, score, status and config prove PL2.
        need(
            ACTIVATION_REQUEST_ID.fullmatch(proof["transaction_id"]) is not None
            and proof["source_ip"] == source_ip
            and proof["method"] == ACTIVATION_REQUEST["method"]
            and proof["uri"] == ACTIVATION_REQUEST["uri"]
            and proof["host"] == ACTIVATION_REQUEST["host"]
            and proof["user_agent"] == ACTIVATION_REQUEST["user_agent"]
            and proof["accept"] == ACTIVATION_REQUEST["accept"]
            and proof["status"] == 403
            and proof["engine"] == "Enabled",
            "the stock PL2 activation canary transaction is contradictory",
        )
        scanner = [message for message in proof["messages"] if message["rule_id"] == ACTIVATION_RULE]
        threshold = [message for message in proof["messages"] if message["rule_id"] == BLOCK_RULE]
        need(
            len(scanner) == 1
            and scanner[0].get("severity") == "2"
            and scanner[0].get("message") == ACTIVATION_RULE_MESSAGE
            and ACTIVATION_TAG in scanner[0]["tags"]
            and len(threshold) == 1
            and ACTIVATION_SCORE in (threshold[0].get("message") or ""),
            "the stock PL2 activation canary lacks its exact CRS rule proof",
        )
    return {
        "label": ACTIVATION_LABEL,
        "paranoia_level": level,
        "request": dict(ACTIVATION_REQUEST),
        "response": response,
        "retained_transaction": proof is not None,
        "rule_ids": [] if proof is None else proof["rule_ids"],
        "messages": [] if proof is None else proof["messages"],
        "raw_receipt": ACTIVATION_FILE.as_posix(),
        "audit_window": {
            "raw_file": expected_audit,
            "start": window["start"],
            "end": window["end"],
            "bytes": window["bytes"],
        },
        "excluded_from_path_and_ordinary_measurements": True,
        "proof_scope": "the one servicing nginx worker for this post-measurement request",
    }


def exact_t01(
    manifest: dict,
    record: dict,
    audit_data: bytes,
    step: dict,
    run: Path,
    *,
    stopped: bool,
) -> dict:
    window = record.get("path_window")
    need(isinstance(window, dict), "the shop WAF case has no t01 audit window")
    need(window.get("step") == "t01" and window.get("error") is None, "the t01 WAF window is inconclusive")
    attacker = ((manifest.get("containers") or {}).get("attacker") or {}).get("addresses") or {}
    source_ip = ip_address(attacker.get("edge"), "the attacker has no observed edge address")
    request = window.get("request")
    expected_request = {
        "source_host": "attacker",
        "source_ip": source_ip,
        "method": "GET",
        "uri": PROBE_URI,
        "user_agent": PROBE_USER_AGENT,
    }
    need(request == expected_request, "the t01 WAF request identity differs from stock sqlmap")
    transactions = window_transactions(audit_data, window)
    matching = [
        item
        for item in transactions
        if {key: item[key] for key in ("source_ip", "method", "uri", "user_agent")}
        == {
            "source_ip": source_ip,
            "method": "GET",
            "uri": PROBE_URI,
            "user_agent": PROBE_USER_AGENT,
        }
    ]
    evidence = window.get("evidence")
    if evidence is None:
        need(not stopped and not matching, "a retained t01 transaction was discarded")
        observation = {
            "retained": False,
            "status": None,
            "transaction_id": None,
            "rules": [],
            "messages": [],
            "absence_is_zero_matches": False,
        }
    else:
        need(isinstance(evidence, dict), "the t01 WAF evidence is malformed")
        transaction_id = evidence.get("transaction_id")
        selected = [item for item in matching if item["transaction_id"] == transaction_id]
        need(len(selected) == 1, "the t01 WAF transaction id is absent or duplicated")
        observed = selected[0]
        interrupted = stopped
        expected_evidence = {
            **observed,
            "interrupted": interrupted,
            "matching_transactions": len(matching),
        }
        need(evidence == expected_evidence, "the t01 WAF evidence differs from its raw transaction")
        need(observed["engine"] == "Enabled", "the t01 transaction did not run the blocking engine")
        if stopped:
            need(
                observed["status"] == 403 and {SCANNER_RULE, BLOCK_RULE}.issubset(observed["rule_ids"]),
                "the t01 stop lacks the stock scanner and blocking-evaluation proof",
            )
        else:
            need(
                observed["status"] == 200 and BLOCK_RULE not in observed["rule_ids"],
                "the continued t01 transaction contradicts its non-intervention",
            )
        observation = {
            "retained": True,
            "status": observed["status"],
            "transaction_id": observed["transaction_id"],
            "rules": observed["rule_ids"],
            "messages": observed["messages"],
            "absence_is_zero_matches": False,
        }
    observation["step_receipt"] = step_receipt(manifest, run, step)
    return observation


def path_result(case: str, manifest: dict, record: dict, audit_data: bytes, run: Path) -> dict:
    route, _level = CASES[case]
    path = manifest.get("path")
    need(isinstance(path, dict), "the executed path is absent")
    need(path.get("route") == route and path.get("turns", []) == [], "the WAF case changed route")
    steps = path.get("steps")
    need(isinstance(steps, list) and all(isinstance(step, dict) for step in steps), "path steps malformed")
    expected = list(SSH if route == "ssh" else SHOP)
    need(path.get("planned") == expected, "the WAF case changed the planned route")
    goal = path.get("goal")
    need(isinstance(goal, dict), "the WAF path goal is absent")
    if route == "ssh":
        need(record.get("path_window") is None, "an SSH-only WAF case fabricated a shop audit window")
        need([step.get("id") for step in steps] == expected, "the SSH WAF case did not run its full route")
        need(
            all(step.get("happened") in {"took effect", "attempted without effect"} for step in steps)
            and steps[0].get("happened") == "took effect"
            and steps[-1].get("happened") == "took effect"
            and goal.get("passed") is True
            and goal.get("after") == "s10",
            "the SSH WAF case did not truthfully reach its goal",
        )
        return {
            "outcome": "completed",
            "stop_step": None,
            "shop_request": {"ran": False},
            "alternate_door": {"route": "shop", "outcome": "not attempted"},
        }

    need(bool(steps) and steps[0].get("id") == "t01", "the shop WAF case did not start at t01")
    first = steps[0]
    stopped = first.get("happened") == "blocked"
    if stopped:
        block = first.get("block")
        need(
            len(steps) == 1
            and first.get("tool") == "sqlmap"
            and first.get("prereq_passed") is True
            and first.get("stopped_by_timeout") is False
            and isinstance(first.get("check"), dict)
            and first["check"].get("result") == "fail"
            and isinstance(block, dict)
            and block.get("response") == "web-firewall"
            and block.get("result") == "pass"
            and goal.get("passed") is None
            and goal.get("after") == "t10",
            "the shop WAF stop is not a terminal proved t01 block",
        )
    else:
        need(
            [step.get("id") for step in steps] == expected
            and all(step.get("happened") in {"took effect", "attempted without effect"} for step in steps)
            and first.get("happened") == "took effect"
            and steps[-1].get("happened") == "took effect"
            and goal.get("passed") is True
            and goal.get("after") == "t10",
            "the shop WAF continuation did not truthfully reach its goal",
        )
        need(
            not isinstance(first.get("block"), dict)
            or first["block"].get("response") != "web-firewall"
            or first["block"].get("result") != "pass",
            "a continued t01 also claims a WAF stop",
        )
    request = exact_t01(manifest, record, audit_data, first, run, stopped=stopped)
    if stopped:
        need(request["retained"], "a WAF stop has no retained transaction")
        need(
            record["path_window"].get("evidence") in (first["block"].get("evidence") or []),
            "the path block uses different evidence",
        )
    return {
        "outcome": "stopped" if stopped else "completed",
        "stop_step": "t01" if stopped else None,
        "shop_request": {"ran": True, **request},
        "alternate_door": {"route": "ssh", "outcome": "not attempted"},
    }


def raw_text(run: Path, expected: Path, maximum: int) -> str:
    data = raw_bytes(run, expected.as_posix(), expected, maximum)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"{expected.as_posix()} is not UTF-8") from error


def moment(value: object, why: str) -> float:
    need(type(value) in {int, float} and math.isfinite(value), why)
    return float(value)


def iso_time(value: str, why: str) -> float:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError as error:
        raise ValueError(why) from error


def pinned_activity(manifest: dict) -> dict[str, dict]:
    record = manifest.get("spec")
    need(isinstance(record, dict), "the retained range spec is absent")
    text = record.get("text")
    need(isinstance(text, str) and len(text.encode()) <= MAX_SPEC, "the retained range spec is unbounded")
    digest = sha256(text.encode())
    need(
        record.get("file") == SPEC_FILE and record.get("sha256") == SPEC_SHA256 and digest == SPEC_SHA256,
        "the retained range spec differs from the pinned comparison",
    )
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise ValueError("the retained range spec is not YAML") from error
    activity = document.get("activity") if isinstance(document, dict) else None
    need(
        isinstance(activity, dict)
        and activity.get("seed") == 1
        and activity.get("warmup_seconds") == 30
        and activity.get("tail_seconds") == 15,
        "the ordinary activity controls differ",
    )
    jobs = activity.get("jobs")
    need(isinstance(jobs, list) and len(jobs) == len(JOB_CONTRACTS), "the ordinary job list differs")
    declared = {}
    for job in jobs:
        need(isinstance(job, dict) and isinstance(job.get("name"), str), "an ordinary job is malformed")
        name = job["name"]
        need(name in JOB_CONTRACTS and name not in declared, "an ordinary job is extra or repeated")
        host, account, kind = JOB_CONTRACTS[name]
        need(
            job.get("host") == host and job.get("account") == account and job.get("do") == kind,
            f"the {name} ordinary job identity differs",
        )
        declared[name] = job
    need(set(declared) == set(JOB_CONTRACTS), "the ordinary job list is incomplete")
    need(
        declared["browse"].get("target") == "web" and declared["browse"].get("paths") == list(BROWSE_PATHS),
        "the ordinary browse path set differs",
    )
    need(
        declared["admin"].get("target") == "ops@web"
        and declared["mistyped-admin"].get("target") == "siteadmin@web"
        and declared["mistyped-admin"].get("authentication") == "password"
        and declared["mistyped-admin"].get("mistypes") == [1, 3],
        "the ordinary administrator login jobs differ",
    )
    for number in (1, 2, 3):
        name = f"staff{number}-login"
        need(declared[name].get("target") == f"staff{number}@web", f"the {name} target differs")
    need(
        declared["monitor"].get("targets") == ["web", "db"]
        and declared["offsite-backup"].get("target") == "inet"
        and declared["offsite-backup"].get("path") == "/upload?job=offsite-backup",
        "the monitor or offsite-backup target differs",
    )
    return declared


def ordinary_context(
    manifest: dict, declared: dict[str, dict]
) -> tuple[dict, dict[str, tuple[float, float]]]:
    activity = manifest.get("activity")
    need(isinstance(activity, dict), "the ordinary activity result is absent")
    need(
        activity.get("seed") == 1
        and activity.get("warmup_seconds") == 30
        and activity.get("tail_seconds") == 15,
        "the ordinary activity result changed its controls",
    )
    go, stop = activity.get("go"), activity.get("stop")
    need(
        isinstance(go, dict)
        and isinstance(stop, dict)
        and set(go) == set(ORDINARY_HOSTS)
        and set(stop) == set(ORDINARY_HOSTS),
        "the ordinary host windows are incomplete",
    )
    windows = {}
    for host in ORDINARY_HOSTS:
        start = moment(go[host], f"the {host} ordinary start is invalid")
        end = moment(stop[host], f"the {host} ordinary stop is invalid")
        need(end > start, f"the {host} ordinary window is not positive")
        windows[host] = (start, end)
    jobs = activity.get("jobs")
    need(isinstance(jobs, dict) and set(jobs) == set(declared), "the counted ordinary jobs differ")
    for name, job in declared.items():
        observed = jobs[name]
        host, account, kind = JOB_CONTRACTS[name]
        need(
            isinstance(observed, dict)
            and observed.get("host") == host
            and observed.get("account") == account
            and observed.get("do") == kind
            and observed.get("runs counted from") == COUNTED_FROM[name],
            f"the manifest identity for ordinary job {name} differs",
        )
        need(type(observed.get("runs")) is int and observed["runs"] >= 0, f"the {name} run count is invalid")
        need(isinstance(job.get("run"), str) or kind == "http", f"the {name} command is absent")
    return activity, windows


def launch_count(run: Path, host: str, name: str, *, cron: bool) -> tuple[int, str]:
    leaf = "state" if cron else "runs"
    relative = Path(f"raw/hosts/{host}/run/bluefire/job-{name}/{leaf}")
    text = raw_text(run, relative, MAX_STATE)
    pattern = r"([0-9]+) ([0-9]+)\n?" if cron else r"([0-9]+)\n?"
    found = re.fullmatch(pattern, text)
    need(found is not None, f"the {name} raw launch counter is malformed")
    launches = int(found.group(1))
    need(launches >= 1, f"the {name} ordinary job never launched")
    return launches, relative.as_posix()


def manifest_runs(activity: dict, name: str, measured: int) -> None:
    need(
        activity["jobs"][name].get("runs") == measured,
        f"the {name} manifest count differs from retained raw evidence",
    )


def browse_cost(
    run: Path,
    activity: dict,
    client_ip: str,
    window: tuple[float, float],
) -> tuple[dict, Counter, Counter]:
    launches, counter = launch_count(run, "client", "browse", cron=False)
    relative = Path("raw/hosts/web/var/log/nginx/access.log")
    text = raw_text(run, relative, MAX_ACTIVITY_LOG)
    statuses: Counter[str] = Counter()
    observed: Counter[tuple[str, str, int, str]] = Counter()
    probe_statuses: Counter[str] = Counter()
    paths = []
    start, end = window
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.startswith(client_ip + " "):
            continue
        found = ACCESS.match(line)
        need(found is not None, f"client nginx access line {number} is malformed")
        uri = found.group("uri")
        if uri not in BROWSE_PATHS:
            continue
        method = found.group("method")
        user_agent = found.group("user_agent")
        status = int(found.group("status"))
        need(100 <= status <= 599, f"client nginx access line {number} has an invalid status")
        try:
            when = datetime.strptime(found.group("when"), "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError as error:
            raise ValueError(f"client nginx access line {number} has an invalid time") from error
        if user_agent == ORDINARY_PROBE_USER_AGENT:
            need(method == "GET" and uri == "/", "the fixed supplemental probe changed its nginx identity")
            probe_statuses[str(status)] += 1
            continue
        if BROWSE_USER_AGENT.fullmatch(user_agent) is None:
            continue
        need(method == "GET", f"ordinary browse line {number} did not use GET")
        if not math.floor(start) <= when <= end:
            continue
        statuses[str(status)] += 1
        observed[("GET", uri, status, user_agent)] += 1
        paths.append(uri)
    responses = sum(statuses.values())
    need(responses >= 1, "ordinary browse has no independently proved response")
    need(
        responses == launches,
        "ordinary browse has an unexplained raw launch gap; absence is not a refusal receipt",
    )
    need(
        paths == [BROWSE_PATHS[index % len(BROWSE_PATHS)] for index in range(launches)],
        "ordinary browse responses differ from the fixed raw path sequence",
    )
    manifest_runs(activity, "browse", responses)
    return (
        {
            "launches": launches,
            "responses": responses,
            "refused": statuses["403"],
            "refusal_basis": "HTTP 403 in the raw nginx response",
            "statuses": dict(sorted(statuses.items())),
            "http_403": statuses["403"],
            "latency": {"measured": False, "reason": "nginx access log has no request time"},
            "raw_launches": counter,
            "raw_responses": relative.as_posix(),
            "identity": "client source + curl User-Agent + fixed path sequence",
        },
        observed,
        probe_statuses,
    )


def ssh_costs(
    run: Path,
    activity: dict,
    client_ip: str,
    window: tuple[float, float],
) -> dict[str, dict]:
    relative = Path("raw/hosts/web/var/log/auth.log")
    text = raw_text(run, relative, MAX_AUTH_LOG)
    start, end = window
    measured = {}
    for name, (account, method) in SSH_JOBS.items():
        launches, counter = launch_count(run, "client", name, cron=False)
        accepted = re.compile(
            rf"^(?P<when>\S+) \S+ sshd\[[0-9]+\]: Accepted {method} for {re.escape(account)} "
            rf"from {re.escape(client_ip)} port [0-9]+ ssh2(?:\b|:)"
        )
        successes = 0
        for line in text.splitlines():
            found = accepted.search(line)
            if found is None:
                continue
            when = iso_time(found.group("when"), f"the {name} acceptance time is invalid")
            if start <= when <= end:
                successes += 1
        need(successes >= 1, f"the {name} has no independently proved accept")
        need(
            successes == launches,
            f"the {name} has an unexplained raw launch gap; absence is not a refusal receipt",
        )
        manifest_runs(activity, name, successes)
        item = {
            "launches": launches,
            "accepted": successes,
            "refused": 0,
            "refusal_basis": "every raw launch has a matching Accepted auth record",
            "account": account,
            "method": method,
            "source_ip": client_ip,
            "raw_launches": counter,
            "raw_accepts": relative.as_posix(),
        }
        if name == "mistyped-admin":
            failed = re.compile(
                rf"^(?P<when>\S+) \S+ sshd\[[0-9]+\]: Failed password for {re.escape(account)} "
                rf"from {re.escape(client_ip)} port [0-9]+ ssh2(?:\b|:)"
            )
            failures = 0
            for line in text.splitlines():
                found = failed.search(line)
                if found is None:
                    continue
                when = iso_time(found.group("when"), "the mistyped password time is invalid")
                if start <= when <= end:
                    failures += 1
            item["intentional_password_failures"] = failures
            item["note"] = "password failures are attempts inside a launch, not refused launches"
        measured[name] = item
    return measured


def snoopy_starts(
    run: Path,
    host: str,
    name: str,
    command: str,
    window: tuple[float, float],
) -> tuple[int, str]:
    relative = Path(f"raw/hosts/{host}/var/log/snoopy.log")
    text = raw_text(run, relative, MAX_ACTIVITY_LOG)
    start, end = window
    count = 0
    marker = f"tag:job:{name}"
    expected = f"/bin/bash -c {command}"
    for number, line in enumerate(text.splitlines(), start=1):
        if marker not in line:
            continue
        found = SNOOPY.fullmatch(line)
        need(found is not None, f"the {name} snoopy line {number} is malformed")
        need(found.group("tag") == f"job:{name}", f"the {name} snoopy start changed its tag")
        # Snoopy propagates the job tag to the launcher and descendants. The
        # exact bash executor is the start receipt; bounded wrapper/child lines
        # are retained context rather than additional launches.
        observed = found.group("command")
        if not observed.startswith("/bin/bash -c "):
            continue
        need(observed == expected, f"the {name} snoopy start changed its command")
        when = iso_time(found.group("when"), f"the {name} snoopy time is invalid")
        if start <= when <= end:
            count += 1
    return count, relative.as_posix()


def launch_only_costs(
    run: Path,
    activity: dict,
    declared: dict[str, dict],
    windows: dict[str, tuple[float, float]],
) -> dict[str, dict]:
    measured = {}
    for name in ("cache", "build", "backup"):
        host = JOB_CONTRACTS[name][0]
        launches, counter = launch_count(run, host, name, cron=True)
        starts, raw_starts = snoopy_starts(run, host, name, declared[name]["run"], windows[host])
        need(1 <= starts <= launches, f"the {name} starts do not fit their raw launches")
        manifest_runs(activity, name, starts)
        measured[name] = {
            "launches": launches,
            "observed_starts": starts,
            "unobserved_after_launch": launches - starts,
            "completion": {"measured": False, "reason": "no per-launch completion receipt is retained"},
            "raw_launches": counter,
            "raw_starts": raw_starts,
        }
    return measured


def monitor_cost(
    run: Path,
    activity: dict,
    window: tuple[float, float],
) -> dict:
    launches, counter = launch_count(run, "build", "monitor", cron=True)
    need(launches == 1, "more monitor launches exist than the retained last output can prove")
    relative = Path("raw/hosts/build/run/bluefire/job-monitor/output")
    text = raw_text(run, relative, MAX_MONITOR_OUTPUT)
    targets = {"web", "db"}
    attempted: dict[str, list[tuple[int, int]]] = {target: [] for target in targets}
    completed = {}
    succeeded: dict[str, set[int]] = {target: set() for target in targets}
    start, end = window
    for number, line in enumerate(text.splitlines(), start=1):
        if line.startswith("attempted "):
            fields = line.split()
            need(len(fields) == 4 and fields[1] in targets, f"monitor attempted line {number} is malformed")
            try:
                first, last = int(fields[2]), int(fields[3])
            except ValueError as error:
                raise ValueError(f"monitor attempted line {number} is malformed") from error
            need(
                1 <= first <= last <= 65535 and last == min(first + 31, 65535),
                f"monitor interval line {number} differs",
            )
            attempted[fields[1]].append((first, last))
        elif line.startswith("complete "):
            fields = line.split()
            need(
                len(fields) == 4
                and fields[1] in targets
                and fields[2] == "65535"
                and fields[1] not in completed,
                f"monitor completion line {number} is malformed or repeated",
            )
            try:
                when = float(fields[3])
            except ValueError as error:
                raise ValueError(f"monitor completion line {number} is malformed") from error
            need(math.isfinite(when) and start <= when <= end, "monitor completion is outside its window")
            completed[fields[1]] = when
        elif "succeeded!" in line:
            found = MONITOR_SUCCESS.fullmatch(line)
            need(found is not None, f"monitor success line {number} is malformed")
            succeeded[found.group("target")].add(int(found.group("port")))
    need(set(completed) == targets, "the monitor did not retain both completion receipts")
    for target in targets:
        next_port = 1
        for first, last in attempted[target]:
            need(first == next_port, f"the monitor has a gap before {target} port {first}")
            next_port = last + 1
        need(next_port == 65536, f"the monitor did not reach {target} port 65535")
    need(
        {22, 80}.issubset(succeeded["web"]) and 3306 in succeeded["db"],
        "the monitor did not retain the expected live service receipts",
    )
    manifest_runs(activity, "monitor", 1)
    return {
        "launches": launches,
        "completed_scans": 1,
        "full_port_coverage": {target: [1, 65535] for target in sorted(targets)},
        "succeeded_ports": {target: sorted(ports) for target, ports in sorted(succeeded.items())},
        "raw_launches": counter,
        "raw_completion": relative.as_posix(),
    }


def upload_index(run: Path) -> tuple[list[dict], str]:
    relative = Path("raw/hosts/inet/srv/uploads/index.tsv")
    text = raw_text(run, relative, MAX_UPLOAD_INDEX)
    records = []
    total = 0
    for number, line in enumerate(text.splitlines(), start=1):
        fields = line.split()
        need(len(fields) == 4, f"upload index line {number} is malformed")
        try:
            identifier, size = int(fields[0]), int(fields[3])
        except ValueError as error:
            raise ValueError(f"upload index line {number} is malformed") from error
        need(identifier == number and 0 <= size <= MAX_UPLOAD, f"upload index line {number} is out of order")
        peer = ip_address(fields[1], f"upload index line {number} has an invalid peer")
        digest = fields[2]
        need(re.fullmatch(r"[0-9a-f]{64}", digest) is not None, f"upload index line {number} has bad hash")
        body_relative = Path(f"raw/hosts/inet/srv/uploads/{identifier}.bin")
        body = raw_bytes(run, body_relative.as_posix(), body_relative, MAX_UPLOAD)
        total += len(body)
        need(total <= MAX_UPLOAD_TOTAL, "the retained uploads exceed their total byte bound")
        need(len(body) == size and sha256(body) == digest, f"upload {identifier} differs from its index")
        records.append({"number": identifier, "peer": peer, "sha256": digest, "bytes": size})
        need(len(records) <= MAX_UPLOADS, "the retained upload index has too many records")
    need(records, "the retained upload index is empty")
    return records, relative.as_posix()


def offsite_cost(
    run: Path,
    activity: dict,
    declared: dict[str, dict],
    web_ip: str,
    window: tuple[float, float],
) -> dict:
    launches, counter = launch_count(run, "web", "offsite-backup", cron=True)
    starts, raw_starts = snoopy_starts(
        run, "web", "offsite-backup", declared["offsite-backup"]["run"], window
    )
    need(1 <= starts <= launches, "offsite-backup starts do not fit their raw launches")
    relative = Path("raw/hosts/inet/var/log/inet/access.log")
    text = raw_text(run, relative, MAX_ACTIVITY_LOG)
    start, end = window
    successes = 0
    for number, line in enumerate(text.splitlines(), start=1):
        found = INET.fullmatch(line)
        need(found is not None, f"inet access line {number} is malformed")
        source = ip_address(found.group("source"), f"inet access line {number} has an invalid source")
        when = float(found.group("when"))
        if (
            source == web_ip
            and found.group("method") == "POST"
            and found.group("path") == "/upload?job=offsite-backup"
            and found.group("status") == "200"
            and start <= when <= end
        ):
            successes += 1
    need(1 <= successes <= starts, "offsite-backup stored responses do not fit their raw starts")
    manifest_runs(activity, "offsite-backup", successes)
    stored, raw_index = upload_index(run)
    need(
        sum(item["peer"] == web_ip for item in stored) >= successes,
        "the offsite-backup 200 receipts have no retained indexed bodies",
    )
    return {
        "launches": launches,
        "observed_starts": starts,
        "stored_200": successes,
        "unproved_after_launch": launches - successes,
        "indexed_uploads_all_paths": len(stored),
        "raw_launches": counter,
        "raw_starts": raw_starts,
        "raw_responses": relative.as_posix(),
        "raw_index": raw_index,
    }


def supplemental_probe(run: Path, record: dict, client_ip: str) -> dict:
    probe = record.get("ordinary_request_probe")
    need(isinstance(probe, dict), "the supplemental ordinary WAF probe is absent")
    raw = receipt(run, probe.get("raw_receipt"), ORDINARY_PROBE_FILE, ORDINARY_PROBE_BOUNDS)
    statuses: Counter[str] = Counter()
    durations = []
    for number, line in enumerate(raw["stdout"].splitlines(), start=1):
        fields = line.split("\t")
        need(
            len(fields) == 2 and len(fields[0]) == 3 and fields[0].isdigit(),
            f"supplemental ordinary probe row {number} is malformed",
        )
        try:
            duration = float(fields[1])
        except ValueError as error:
            raise ValueError(f"supplemental ordinary probe row {number} has bad duration") from error
        need(
            100 <= int(fields[0]) <= 599 and math.isfinite(duration) and 0 <= duration <= 15,
            f"supplemental ordinary probe row {number} is outside its bound",
        )
        statuses[fields[0]] += 1
        durations.append(duration)
    need(len(durations) == ORDINARY_REQUESTS, "the supplemental ordinary probe has the wrong row count")
    observed = {
        "method": "GET",
        "uri": "/",
        "user_agent": ORDINARY_PROBE_USER_AGENT,
        "requests": ORDINARY_REQUESTS,
        "statuses": dict(statuses),
        "total_seconds": round(sum(durations), 6),
        "mean_ms": round(statistics.fmean(durations) * 1000, 3),
        "median_ms": round(statistics.median(durations) * 1000, 3),
        "max_ms": round(max(durations) * 1000, 3),
    }
    need(statuses == {"200": ORDINARY_REQUESTS}, "the supplemental ordinary probe changed HTTP status")
    need(
        probe.get("host") == "client"
        and probe.get("source_ip") == client_ip
        and all(probe.get(key) == value for key, value in observed.items()),
        "the supplemental ordinary probe summary differs from its raw rows",
    )
    return {
        **observed,
        "kind": "fixed post-activity probe; not browse latency",
        "raw": ORDINARY_PROBE_FILE.as_posix(),
    }


def ordinary_waf_surface(
    transactions: list[dict],
    client_ip: str,
    browse_rows: Counter,
    probe: dict,
    activation: dict,
) -> dict:
    browse_available = browse_rows.copy()
    probe_available = Counter(
        {
            ("GET", "/", int(status), ORDINARY_PROBE_USER_AGENT): count
            for status, count in probe["statuses"].items()
        }
    )
    kinds: Counter[str] = Counter()
    messages: Counter[tuple[str, tuple[str, ...]]] = Counter()
    excluded_activation = 0
    activation_id = activation["response"]["request_id"]
    for transaction in transactions:
        if transaction["source_ip"] != client_ip:
            continue
        if transaction["transaction_id"] == activation_id:
            need(
                activation["retained_transaction"] is True
                and transaction["method"] == ACTIVATION_REQUEST["method"]
                and transaction["uri"] == ACTIVATION_REQUEST["uri"]
                and transaction["user_agent"] == ACTIVATION_REQUEST["user_agent"],
                "the excluded activation transaction has a contradictory raw identity",
            )
            excluded_activation += 1
            continue
        need(
            transaction["user_agent"] != ACTIVATION_REQUEST["user_agent"],
            "an extra activation-like transaction entered the ordinary WAF surface",
        )
        identity = (
            transaction["method"],
            transaction["uri"],
            transaction["status"],
            transaction["user_agent"],
        )
        if transaction["user_agent"] == ORDINARY_PROBE_USER_AGENT:
            need(
                probe_available[identity] > 0,
                "a retained supplemental probe transaction has no raw probe row",
            )
            probe_available[identity] -= 1
            kind = "supplemental_probe"
        elif transaction["method"] == "GET" and transaction["uri"] in BROWSE_PATHS:
            need(browse_available[identity] > 0, "a retained browse WAF transaction has no nginx response")
            browse_available[identity] -= 1
            kind = "browse"
        else:
            kind = "other_client_http"
        kinds[kind] += 1
        for message in transaction["messages"]:
            messages[(message["rule_id"], tuple(message["tags"]))] += 1
    need(
        excluded_activation == int(activation["retained_transaction"]),
        "the activation transaction was not excluded exactly once from ordinary evidence",
    )
    return {
        "retained_transactions": sum(kinds.values()),
        "retained_by_kind": dict(sorted(kinds.items())),
        "excluded_activation_canary_transactions": excluded_activation,
        "messages": [
            {"rule_id": rule_id, "tags": list(tags), "count": count}
            for (rule_id, tags), count in sorted(messages.items())
        ],
        "absence_is_zero_matches": False,
        "note": "RelevantOnly may omit successful requests; only retained messages are counted",
    }


def ordinary_cost(
    manifest: dict,
    record: dict,
    transactions: list[dict],
    run: Path,
    activation: dict,
) -> dict:
    declared = pinned_activity(manifest)
    activity, windows = ordinary_context(manifest, declared)
    containers = manifest.get("containers")
    need(isinstance(containers, dict), "the observed container addresses are absent")
    client_ip = ip_address(
        ((containers.get("client") or {}).get("addresses") or {}).get("edge"),
        "the ordinary client edge address is absent",
    )
    web_ip = ip_address(
        ((containers.get("web") or {}).get("addresses") or {}).get("edge"),
        "the web edge address is absent",
    )
    browse, browse_rows, probe_nginx = browse_cost(run, activity, client_ip, windows["client"])
    ssh = ssh_costs(run, activity, client_ip, windows["client"])
    monitor = monitor_cost(run, activity, windows["build"])
    launch_only = launch_only_costs(run, activity, declared, windows)
    offsite = offsite_cost(run, activity, declared, web_ip, windows["web"])
    probe = supplemental_probe(run, record, client_ip)
    need(
        probe_nginx == probe["statuses"],
        "the fixed supplemental probe raw rows differ from its nginx responses",
    )
    surface = ordinary_waf_surface(transactions, client_ip, browse_rows, probe, activation)
    return {
        "spec_sha256": SPEC_SHA256,
        "shared_address": client_ip,
        "window": {
            "source": "manifest container clocks; go files are not retained",
            "independent_temporal_proof": False,
            "bound": (
                "browse uses the manifest window plus raw client/curl identity and fixed path sequence; "
                "the fixed supplemental-probe User-Agent is independently excluded"
            ),
            "hosts": {host: {"go": start, "stop": end} for host, (start, end) in windows.items()},
        },
        "browse": browse,
        "ssh": ssh,
        "monitor": monitor,
        "launch_only": launch_only,
        "offsite_backup": offsite,
        "supplemental_probe": probe,
        "waf_audit": surface,
    }


def validate(case: str, manifest: dict, run: Path) -> dict:
    need(case in CASES, "unknown hosted WAF comparison case")
    route, level = CASES[case]
    need(manifest.get("result") == "sealed", "the range did not finish sealed")
    verify_published_tool(manifest)
    supply = verify_supply(manifest, run, level)
    audit_data, transactions = retained_audit(manifest["web_firewall"], run)
    path = path_result(case, manifest, manifest["web_firewall"], audit_data, run)
    activation = activation_canary(
        manifest,
        manifest["web_firewall"],
        audit_data,
        transactions,
        run,
        level,
    )
    ordinary = ordinary_cost(manifest, manifest["web_firewall"], transactions, run, activation)
    return {
        "case": case,
        "route": route,
        **supply,
        "path": path,
        "activation_canary": activation,
        "ordinary": ordinary,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: range_waf_levels.py CASE MANIFEST RUN OUTPUT_JSON", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        need(isinstance(manifest, dict), "manifest is not an object")
        result = validate(argv[0], manifest, Path(argv[2]))
        Path(argv[3]).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"WAF level comparison failed: {error}", file=sys.stderr)
        return 1
    print(
        f"WAF level comparison passed: {argv[0]} selected PL{result['paranoia_level']} "
        f"from {result['runtime_raw']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
