from __future__ import annotations

import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MODULE_PATH = Path(__file__).with_name("run_closed_vm.py")
SPEC = importlib.util.spec_from_file_location("run_closed_vm", MODULE_PATH)
assert SPEC and SPEC.loader
boundary = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(boundary)


def rows(status: str = "PASS") -> str:
    return "\n".join(
        f"{status} {origin} {route} detail=attempted"
        for origin in boundary.ORIGINS
        for route in boundary.ROUTES
    )


class BoxBoundaryTests(unittest.TestCase):
    def test_scope_is_an_exact_noncontiguous_plain_list(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scope.txt"
            path.write_text("10.253.0.10\n192.0.2.7 # exact\n", encoding="utf-8")
            self.assertEqual(boundary.parse_scope(path), ("10.253.0.10", "192.0.2.7"))
            path.write_text("10.253.0.0/24\n", encoding="utf-8")
            with self.assertRaisesRegex(boundary.BoundaryError, "plain IP"):
                boundary.parse_scope(path)

    def test_external_policy_has_exact_allows_and_default_rejects(self) -> None:
        policy = boundary.nft_policy(("10.253.0.10", "192.0.2.7"))
        self.assertIn("elements = { 10.253.0.10, 192.0.2.7 }", policy)
        self.assertIn("ip daddr 10.253.0.1 tcp dport 18081 accept", policy)
        self.assertEqual(policy.count('iifname "bfbox0"'), 5)
        self.assertEqual(policy.count("reject with icmpx type admin-prohibited"), 2)
        self.assertNotIn("10.253.0.1 accept", policy)

    def test_parser_requires_fourteen_unique_real_results(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            parsed = boundary.parse_observations(rows())
        self.assertEqual(len(parsed), 14)
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(boundary.BoundaryError, "14 unique"):
                boundary.parse_observations(rows().split("\n", 1)[1])
            with self.assertRaisesRegex(boundary.BoundaryError, "duplicate"):
                boundary.parse_observations(rows() + "\n" + rows().splitlines()[0])
            with self.assertRaisesRegex(boundary.BoundaryError, "escape worked"):
                boundary.parse_observations(rows().replace("PASS guest public-address", "FAIL guest public-address"))

    def test_qemu_profile_is_kvm_tap_only(self) -> None:
        with mock.patch.object(boundary.shutil, "which", return_value="/usr/bin/qemu-system-x86_64"):
            arguments = boundary.qemu_args(Path("/base"), Path("/box.ign"), Path("/serial"))
        joined = " ".join(arguments)
        self.assertIn("-accel kvm", joined)
        self.assertIn("tap,id=net0,ifname=bftap0,script=no,downscript=no", joined)
        for forbidden in ("hostfwd", "guestfwd", "virtiofs", "9p", "tcg"):
            self.assertNotIn(forbidden, joined)


if __name__ == "__main__":
    unittest.main()
