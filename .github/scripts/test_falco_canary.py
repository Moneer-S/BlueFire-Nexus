#!/usr/bin/env python3
"""Pure contract tests for the hosted-only stock Falco canary."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[2]
SCRIPT = ROOT / ".github" / "scripts" / "falco_canary.py"
SUPPLY = ROOT / ".github" / "falco" / "stock-canary.toml"
WORKFLOW = ROOT / ".github" / "workflows" / "falco-canary.yml"
SPEC = importlib.util.spec_from_file_location("falco_canary", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
canary = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(canary)


class FalcoCanaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.supply = canary.load_supply(SUPPLY)

    def metric(
        self,
        *,
        sample: int = 1,
        events: int = 12,
        drops: int = 0,
        matches: int = 1,
    ) -> dict:
        return {
            "sample": sample,
            "output_fields": {
                "falco.version": "0.45.2",
                "scap.engine_name": "modern_bpf",
                "falco.sha256_rules_file.falco_rules_yaml": self.supply["rules"]["sha256"],
                "falco.num_evts": events,
                "scap.n_evts": events,
                "scap.n_drops": drops,
                "scap.n_drops_buffer_total": drops,
                "scap.n_drops_auxmap_reentrancy": drops,
                "scap.n_drops_auxmap_pool_full": drops,
                "falco.outputs_queue_num_drops": drops,
                "falco.rules.Search_Private_Keys_or_Passwords": matches,
            },
        }

    def terminal_result(self, *, kernel_drops: int = 0, output_drops: int = 0) -> dict:
        drop_counters = {
            "falco.outputs_queue_num_drops": output_drops,
            "scap.n_drops": kernel_drops,
            "scap.n_drops_auxmap_pool_full": 0,
            "scap.n_drops_auxmap_reentrancy": 0,
            "scap.n_drops_buffer_total": kernel_drops,
        }
        incomplete_keys = sorted(key for key, value in drop_counters.items() if value > 0)
        document = canary._empty_report(self.supply)
        document["status"] = "incomplete" if incomplete_keys else "passed"
        document["failure"] = None
        document["supply"]["image_verified"] = True
        document["supply"]["rules_verified"] = True
        document["boundary"] = {
            "network": "none",
            "pid_namespace": "private",
            "ipc_namespace": "private",
            "read_only_root": True,
            "capabilities": list(canary.EXPECTED_CAPS),
            "no_new_privileges": True,
            "docker_socket": False,
            "device_mounts": 0,
            "bind_mounts": 3,
        }
        document["startup"] = {"engine": "modern_ebpf"}
        document["event"] = {
            "scoped_by_unique_argument_container_tag_and_time": True,
            "container_id_correlated": True,
            "environment_tag_correlated": True,
            "origin": "digest-pinned-container",
            "scope": "standalone-compatibility-canary",
            "range_container_coverage_claimed": False,
            "route_or_ordinary_result_claimed": False,
        }
        document["health"] = {
            "metrics_snapshots": 2,
            "metrics_record_shapes": {"documents": 2, "shapes": []},
            "captured_events": 14,
            "captured_events_increased": True,
            "processed_events": 14,
            "dropped_events": kernel_drops,
            "output_drops": output_drops,
            "target_rule_matches": 1,
            "drop_counters": drop_counters,
            "incomplete_metric_keys": incomplete_keys,
            "observed_metric_keys": sorted(drop_counters),
            "falco_incomplete": bool(incomplete_keys),
            "zero_loss": not incomplete_keys,
        }
        document["drain"] = {"clean": True}
        document["cleanup"] = {
            "container_removed": True,
            "event_container_removed": True,
            "inventory_containers_removed": True,
            "private_data_removed": True,
            "probe_data_removed": True,
            "bpf_state_checked": True,
        }
        return document

    def test_supply_is_the_exact_stock_release(self) -> None:
        falco = self.supply["falco"]
        rules = self.supply["rules"]
        self.assertEqual(falco["version"], "0.45.2")
        self.assertEqual(set(rules), {"release", "embedded_file", "sha256"})
        self.assertEqual(
            falco["image"]["index_digest"],
            "sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e",
        )
        self.assertEqual(
            falco["image"]["manifest_digest"],
            "sha256:27a94a2841d872ec5ff158f2c86a9d87b0b74503d0445d63cbd57d6d1545e102",
        )
        self.assertEqual(rules["release"], "falco-rules-5.2.0")
        self.assertEqual(
            self.metric()["output_fields"]["falco.sha256_rules_file.falco_rules_yaml"],
            rules["sha256"],
        )

    def test_rule_inventory_keeps_enabled_and_disabled_stock_rules(self) -> None:
        rules = canary.rule_inventory("""- list: ignored
  items: [one]
- rule: Search Private Keys or Passwords
  condition: spawned_process
  enabled: true
- rule: Disabled Stock Rule
  condition: never_true
  enabled: false
- macro: end
  condition: never_true
""")
        self.assertEqual(
            rules,
            [
                {"name": "Search Private Keys or Passwords", "enabled": True},
                {"name": "Disabled Stock Rule", "enabled": False},
            ],
        )

    def test_metrics_require_exact_rules_and_preserve_measured_loss(self) -> None:
        first = self.metric(sample=1, events=10, matches=0)
        final = self.metric(sample=2, events=14, matches=1)
        summary = canary.metrics_summary([first, final], self.supply)
        self.assertEqual(summary["snapshots"], 2)
        self.assertEqual(
            summary["record_shapes"],
            {
                "documents": 2,
                "shapes": [
                    {
                        "count": 2,
                        "keys": ["output_fields", "sample"],
                        "types": {"output_fields": "object", "sample": "integer"},
                    }
                ],
            },
        )
        self.assertEqual(summary["captured_events"], 14)
        self.assertEqual(summary["processed_events"], 14)
        self.assertEqual(summary["target_rule_matches"], 1)
        self.assertTrue(summary["complete"])
        self.assertTrue(all(value == 0 for value in summary["drop_counters"].values()))

        lost = copy.deepcopy(final)
        lost["output_fields"]["scap.n_drops"] = 3
        lost["output_fields"]["scap.n_drops_buffer_total"] = 2
        lost["output_fields"]["falco.outputs_queue_num_drops"] = 4
        incomplete = canary.metrics_summary([lost], self.supply)
        self.assertFalse(incomplete["complete"])
        self.assertEqual(incomplete["dropped_events"], 3)
        self.assertEqual(incomplete["output_drops"], 4)
        self.assertEqual(
            incomplete["incomplete_metric_keys"],
            [
                "falco.outputs_queue_num_drops",
                "scap.n_drops",
                "scap.n_drops_buffer_total",
            ],
        )
        self.assertEqual(incomplete["drop_counters"]["scap.n_drops"], 3)
        self.assertEqual(incomplete["drop_counters"]["scap.n_drops_buffer_total"], 2)
        self.assertEqual(incomplete["drop_counters"]["falco.outputs_queue_num_drops"], 4)

        regressed = self.metric(sample=1, events=10, drops=2, matches=0)
        with self.assertRaises(canary.CanaryError) as caught:
            canary.metrics_summary([regressed, final], self.supply)
        self.assertEqual(
            (caught.exception.stage, caught.exception.code),
            ("metrics", "drop-counter-regressed"),
        )

        wrapped = copy.deepcopy(final)
        wrapped["rule"] = "Falco internal: metrics snapshot"
        with self.assertRaises(canary.CanaryError) as caught:
            canary.metrics_summary([wrapped], self.supply)
        self.assertEqual(
            (caught.exception.stage, caught.exception.code), ("metrics", "wrong-record")
        )

    def test_startup_exit_receipt_is_bounded_and_contains_no_raw_log(self) -> None:
        receipt = canary._startup_exit_receipt(
            {
                "RestartCount": 0,
                "State": {
                    "Dead": False,
                    "Error": "/private/runner/runtime detail",
                    "ExitCode": 1,
                    "OOMKilled": False,
                    "Restarting": False,
                },
            },
            (
                b"Falco version: 0.45.2\n"
                b"Opening 'syscall' source with modern BPF probe.\n"
                b"BPF program load failed: Operation not permitted at /private/runner\n"
            ),
            "0.45.2",
        )
        self.assertEqual(
            receipt["container_state"],
            {
                "dead": False,
                "exit_code": 1,
                "oom_killed": False,
                "restarting": False,
                "restart_count": 0,
                "runtime_error_present": True,
            },
        )
        self.assertEqual(receipt["classification"], ["bpf-load", "permission"])
        self.assertEqual(receipt["operational_error_categories"], {"bpf-load": 1, "permission": 1})
        self.assertNotIn("/private/runner", str(receipt))

    def test_real_event_is_bound_to_exact_container_argument_tag_and_time(self) -> None:
        event_time = "2026-11-30T12:00:00.123456789Z"
        instant = canary.timestamp_ns(event_time)
        container_id = "a" * 64
        tag = "canary:unique"
        document = {
            "time": event_time,
            "rule": "Search Private Keys or Passwords",
            "priority": "Warning",
            "source": "syscall",
            "output_fields": {
                "evt.type": "execve",
                "proc.name": "find",
                "proc.args": "/canary-probe -name id_rsa-unique -print",
                "container.id": container_id[:12],
                "proc.aenv[BLUEFIRE_TAG]": tag,
            },
        }
        matched = canary.scoped_events(
            [document],
            self.supply,
            "id_rsa-unique",
            container_id,
            tag,
            instant - 1,
            instant + 1,
        )
        self.assertEqual(matched, [document])
        with self.assertRaises(canary.CanaryError):
            canary.scoped_events(
                [document],
                self.supply,
                "id_rsa-unique",
                "b" * 64,
                tag,
                instant - 1,
                instant + 1,
            )

    def test_boundary_has_only_private_namespaces_four_caps_and_three_mounts(self) -> None:
        sensor = Path("/runner/private/sensor-output")
        tracefs = Path("/sys/kernel/tracing")
        inspected = {
            "HostConfig": {
                "Privileged": False,
                "NetworkMode": "none",
                "PidMode": "",
                "IpcMode": "private",
                "ReadonlyRootfs": True,
                "CapAdd": ["CAP_BPF", "CAP_PERFMON", "CAP_SYS_RESOURCE", "CAP_SYS_PTRACE"],
                "CapDrop": ["CAP_ALL"],
                "Devices": [],
                "PortBindings": {},
                "Links": None,
                "SecurityOpt": ["no-new-privileges"],
            },
            "Config": {
                "Hostname": "falco-hosted-canary",
                "Labels": {"bluefire.falco.canary": "true"},
            },
            "Mounts": [
                {"Type": "bind", "Source": "/proc", "Destination": "/host/proc", "RW": False},
                {
                    "Type": "bind",
                    "Source": str(tracefs),
                    "Destination": "/sys/kernel/tracing",
                    "RW": False,
                },
                {
                    "Type": "bind",
                    "Source": str(sensor),
                    "Destination": "/canary-private",
                    "RW": True,
                },
            ],
        }
        result = canary.verify_boundary(inspected, sensor, tracefs)
        self.assertFalse(result["docker_socket"])
        self.assertEqual(result["capabilities"], list(canary.EXPECTED_CAPS))
        privileged = copy.deepcopy(inspected)
        privileged["HostConfig"]["Privileged"] = True
        with self.assertRaises(canary.CanaryError):
            canary.verify_boundary(privileged, sensor, tracefs)

    def test_event_container_is_exact_pinned_private_and_capless(self) -> None:
        reference = self.supply["falco"]["image"]["reference"]
        probe = Path("/runner/probe")
        marker = "id_rsa-unique"
        tag = "canary:unique"
        command = canary.event_container_command(reference, probe, marker, tag)
        joined = " ".join(command)
        self.assertEqual(command[:2], ["docker", "create"])
        self.assertIn(canary.EVENT_NAME, command)
        self.assertIn(reference, command)
        self.assertNotIn("--privileged", command)
        self.assertNotIn("--cap-add", command)
        self.assertNotIn("docker.sock", joined)
        self.assertIn("--read-only", command)
        self.assertIn("--entrypoint", command)

        container_id = "a" * 64
        image_id = "sha256:" + ("b" * 64)
        inspected = {
            "Id": container_id,
            "Name": f"/{canary.EVENT_NAME}",
            "Image": image_id,
            "Path": "/bin/sh",
            "Args": [
                "-c",
                '/usr/bin/find /canary-probe -name "$1" -print',
                "bluefire-canary",
                marker,
            ],
            "HostConfig": {
                "Privileged": False,
                "NetworkMode": "none",
                "PidMode": "",
                "IpcMode": "private",
                "ReadonlyRootfs": True,
                "CapAdd": None,
                "CapDrop": ["CAP_ALL"],
                "Devices": [],
                "PortBindings": {},
                "Links": None,
                "SecurityOpt": ["no-new-privileges:true"],
            },
            "Config": {
                "Image": reference,
                "Labels": {canary.EVENT_LABEL: "true"},
                "Env": [f"BLUEFIRE_TAG={tag}"],
            },
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": str(probe),
                    "Destination": "/canary-probe",
                    "RW": False,
                }
            ],
        }
        actual_id, boundary = canary.verify_event_container(
            inspected,
            probe,
            reference,
            image_id,
            marker,
            tag,
        )
        self.assertEqual(actual_id, container_id)
        self.assertEqual(boundary["container_id_prefix_length"], 12)
        self.assertEqual(boundary["capabilities"], [])

        wrong_image = copy.deepcopy(inspected)
        wrong_image["Image"] = "sha256:" + ("c" * 64)
        with self.assertRaises(canary.CanaryError):
            canary.verify_event_container(
                wrong_image,
                probe,
                reference,
                image_id,
                marker,
                tag,
            )

    def test_bpf_programs_maps_and_links_are_closed(self) -> None:
        result = canary.bpf_closure(
            {"programs": {1}, "maps": {2}, "links": set()},
            {"programs": {1, 10, 11}, "maps": {2, 20}, "links": {30}},
            {"programs": {1, 50}, "maps": {2}, "links": set()},
        )
        self.assertEqual(result["programs_loaded"], 2)
        self.assertTrue(result["introduced_state_removed"])
        with self.assertRaises(canary.CanaryError):
            canary.bpf_closure(
                {"programs": {1}, "maps": set(), "links": set()},
                {"programs": {1, 10}, "maps": set(), "links": set()},
                {"programs": {1, 10}, "maps": set(), "links": set()},
            )

    def test_cleanup_requires_a_healthy_daemon_to_confirm_absence(self) -> None:
        def done(returncode: int, stdout: bytes = b"") -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=b"")

        class Runner:
            def __init__(self, results: list[subprocess.CompletedProcess[bytes]]) -> None:
                self.results = iter(results)

            def run(self, *args, **kwargs) -> subprocess.CompletedProcess[bytes]:
                return next(self.results)

        removed = Runner(
            [
                done(0),
                done(0),
                done(1),
                done(0, b'"another-container"\n'),
            ]
        )
        self.assertTrue(canary._remove_container(removed, canary.SENSOR_NAME, "sensor"))

        daemon_error = Runner(
            [
                done(1),
                done(1),
                done(1),
            ]
        )
        self.assertFalse(canary._remove_container(daemon_error, canary.SENSOR_NAME, "sensor"))

        still_present = Runner(
            [
                done(0),
                done(1),
                done(0),
            ]
        )
        self.assertFalse(canary._remove_container(still_present, canary.SENSOR_NAME, "sensor"))

    def test_sensor_command_has_no_broad_fallback(self) -> None:
        command = canary.sensor_command(
            self.supply["falco"]["image"]["reference"],
            self.supply["canary"]["rule"],
            Path("/runner/private/sensor"),
            Path("/sys/kernel/tracing"),
        )
        joined = " ".join(command)
        self.assertNotIn("--privileged", command)
        self.assertNotIn("SYS_ADMIN", command)
        self.assertNotIn("driver-loader", joined)
        self.assertNotIn("docker.sock", joined)
        self.assertNotIn("--pid", command)
        self.assertIn("engine.kind=modern_ebpf", command)
        self.assertIn("file_output.filename=/canary-private/alerts.jsonl", command)
        self.assertIn("--hostname", command)
        self.assertNotIn("FALCO_HOSTNAME", joined)
        append_options = [item for item in command if item.startswith("append_output[]=")]
        self.assertEqual(len(append_options), 1)
        self.assertIn('"container.id"', append_options[0])
        self.assertIn('"proc.args"', append_options[0])
        self.assertIn('"proc.aenv[BLUEFIRE_TAG]"', append_options[0])
        self.assertEqual(command.count("/etc/falco/falco_rules.yaml"), 1)

    def test_public_result_rejects_private_paths_and_addresses(self) -> None:
        document = canary._empty_report(self.supply)
        document["cleanup"] = {
            "container_removed": True,
            "event_container_removed": True,
            "inventory_containers_removed": True,
            "private_data_removed": True,
            "probe_data_removed": True,
            "bpf_state_checked": False,
        }
        canary.validate_public_result(document)
        leaked = copy.deepcopy(document)
        leaked["runner"]["kernel_release"] = "/home/runner/private"
        with self.assertRaises(canary.CanaryError):
            canary.validate_public_result(leaked)
        addressed = copy.deepcopy(document)
        addressed["runner"]["kernel_release"] = "192.0.2.1"
        with self.assertRaises(canary.CanaryError):
            canary.validate_public_result(addressed)

    def test_terminal_result_marks_measured_loss_incomplete_without_claiming_pass(self) -> None:
        passed = self.terminal_result()
        canary.validate_public_result(passed)

        incomplete = self.terminal_result(kernel_drops=3, output_drops=4)
        canary.validate_public_result(incomplete)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "result.json"
            path.write_text(json.dumps(incomplete), encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(canary.require_pass(path), 0)
            self.assertIn("INCOMPLETE measured-loss", output.getvalue())
            self.assertNotIn("PASS", output.getvalue())

        passed_with_loss = copy.deepcopy(incomplete)
        passed_with_loss["status"] = "passed"
        with self.assertRaises(canary.CanaryError) as caught:
            canary.validate_public_result(passed_with_loss)
        self.assertEqual(
            (caught.exception.stage, caught.exception.code),
            ("result", "status-health-mismatch"),
        )

        incomplete_without_loss = copy.deepcopy(passed)
        incomplete_without_loss["status"] = "incomplete"
        with self.assertRaises(canary.CanaryError) as caught:
            canary.validate_public_result(incomplete_without_loss)
        self.assertEqual(
            (caught.exception.stage, caught.exception.code),
            ("result", "status-health-mismatch"),
        )

    def test_hosted_policy_refuses_local_or_self_hosted_execution(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env = {
                "GITHUB_ACTIONS": "true",
                "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_OS": "Linux",
                "ImageOS": "ubuntu24",
                "RUNNER_TEMP": str(root),
            }
            if platform.machine() == "x86_64":
                canary.hosted_policy(
                    env,
                    root / "falco-private-test",
                    root / "result" / "canary.json",
                )
            env["RUNNER_ENVIRONMENT"] = "self-hosted"
            with self.assertRaises(canary.CanaryError):
                canary.hosted_policy(
                    env,
                    root / "falco-private-test",
                    root / "result" / "canary.json",
                )

    def test_workflow_is_fixed_to_the_standard_hosted_runner_and_safe_artifact(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-24.04", text)
        self.assertNotIn("self-hosted", text)
        self.assertIn("RUNNER_ENVIRONMENT", SCRIPT.read_text(encoding="utf-8"))
        self.assertIn("continue-on-error: true", text)
        self.assertIn("if: always() && steps.validate.outcome == 'success'", text)
        self.assertIn("path: ${{ runner.temp }}/falco-canary-result/falco-canary.json", text)
        self.assertNotIn("docker logs", text)
        self.assertNotIn("driver-loader", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
