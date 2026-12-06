from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Iterator

import pytest

from bluefire import file_access_enrollment
from bluefire.api import generate_browser_bootstrap_capability
from bluefire.service import BlueFireService
from tests_platform.test_api import json_body, request, running_server

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def service(tmp_path: Path) -> Iterator[BlueFireService]:
    instance = BlueFireService(
        project_root=ROOT, runs_dir=tmp_path / "runs", product_db_path=tmp_path / "product.sqlite3"
    )
    try:
        yield instance
    finally:
        instance.close()


@pytest.mark.skipif(sys.platform != "linux", reason="the Linux reader of the setup")
def test_the_status_says_no_setup_under_the_lab_accounts_uid_outside_the_lab_session(
    service: BlueFireService, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The app's container runs as UID 1000 unless told otherwise, which is the lab account's
    UID, in a session that is not the isolated lab session. The Environments and File access
    screens ask for this status: it says that no setup is available, where the route used to
    answer 500 and the screens showed "The platform service returned an invalid response"."""

    # Whoever runs this test stands in for that account: the reader goes on to check the
    # session, which is no lab session on a developer machine or a CI runner.
    monkeypatch.setattr(file_access_enrollment, "OWNER_UID", os.getuid())

    with running_server(
        service,  # type: ignore[arg-type]
        bootstrap_capability=generate_browser_bootstrap_capability(),
    ) as (server, _):
        status, _headers, payload = request(server, "GET", "/api/v1/file-access/status")

    assert status == 200
    assert json_body(payload) == {
        "schema_version": "bluefire.file-access-status.v1",
        "available": False,
        "problem": {
            "code": "file_access_enrollment_unavailable",
            "message": "An explicitly enrolled disposable Linux non-owner session is required.",
        },
        "enrollment": None,
        "allowed_operations": [],
    }
