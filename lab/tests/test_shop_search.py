"""The shop's separate planted search flaw and its one back-office credential."""

import sqlite3
from pathlib import Path

APP = Path(__file__).parents[1] / "range" / "app"


def database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript((APP / "shop.sql").read_text())
    return db


def test_shop_sql_keeps_the_catalog_and_adds_one_release_manager_credential() -> None:
    with database() as db:
        items = db.execute("SELECT id, name, price FROM items ORDER BY id").fetchall()
        staff = db.execute("SELECT username, job_title, password FROM staff").fetchall()

    assert items == [
        (1, "Blue mug", 9.5),
        (2, "Fire poker", 24),
        (3, "Nexus sticker", 1.25),
    ]
    assert len(staff) == 1
    username, job_title, password = staff[0]
    assert (username, job_title) == ("release-manager", "release manager")
    assert password == "release-ready-2026"  # pragma: allowlist secret


def test_search_is_an_intentional_single_query_flaw_beside_the_safe_page() -> None:
    search = (APP / "search.php").read_text()
    index = (APP / "index.php").read_text()

    assert "SELECT id, name, price FROM items WHERE name = '$q' ORDER BY id" in search
    assert "$db->query($sql)" in search
    assert "prepare(" not in search
    assert "multi_query(" not in search
    assert "real_escape_string" not in search
    assert "htmlspecialchars(" in search
    for column in ("id", "name", "price"):
        assert f"h($row['{column}'])" in search

    assert "$db->prepare(" in index
    assert "$query->bind_param(" in index
