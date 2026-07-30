"""Store: migrations apply + are idempotent + tamper-evident; ingest→query round-trip;
the users table has NO personal-identifier columns (DESIGN §2.7)."""

from pathlib import Path

import duckdb
import pytest

from orgintel.store import ingest, queries
from orgintel.store.migrations import MigrationError, migrate


@pytest.fixture
def conn() -> duckdb.DuckDBPyConnection:
    c = duckdb.connect(":memory:")
    migrate(c)
    return c


def test_migration_idempotent(conn: duckdb.DuckDBPyConnection) -> None:
    assert migrate(conn) == []  # already applied


def test_all_tables_created(conn: duckdb.DuckDBPyConnection) -> None:
    names = {r[0] for r in conn.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema='main'"
    ).fetchall()}
    assert {"principals", "field_perms", "object_perms", "system_perms",
            "users", "assignments", "snapshots", "field_catalog"} <= names


def test_users_table_has_no_pii_columns(conn: duckdb.DuckDBPyConnection) -> None:
    cols = {r[0].lower() for r in conn.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_name='users'"
    ).fetchall()}
    assert "name" not in cols
    assert "email" not in cols
    assert "username" not in cols
    assert "is_service_account" in cols


def test_tampering_with_applied_migration_is_detected() -> None:
    c = duckdb.connect(":memory:")
    migrate(c)
    c.execute("UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1")
    with pytest.raises(MigrationError):
        migrate(c)


def test_ingest_query_roundtrip(conn: duckdb.DuckDBPyConnection) -> None:
    sid = "TEST01"
    ingest.insert_principals(conn, sid, [
        {"principal_id": "0PS001", "kind": "profile", "api_name": "Sales User",
         "profile_id": "00e001", "license_name": "Salesforce"},
    ])
    ingest.insert_object_perms(conn, sid, [
        {"ParentId": "0PS001", "SobjectType": "Account", "PermissionsCreate": True,
         "PermissionsRead": True, "PermissionsEdit": False, "PermissionsDelete": False,
         "PermissionsViewAllRecords": False, "PermissionsModifyAllRecords": False},
    ])
    ingest.insert_system_perms(conn, sid, [
        {"parent_id": "0PS001", "perm_name": "ModifyAllData", "granted": True},
        {"parent_id": "0PS001", "perm_name": "ViewSetup", "granted": False},  # dropped
    ])
    ingest.insert_users(conn, sid, [
        {"user_id": "005001", "profile_id": "00e001", "user_type": "Standard",
         "is_active": True, "is_service_account": False},
    ])
    ingest.record_snapshot(conn, sid, {
        "org_id": "00D001", "instance_url": "https://x", "api_version": "60.0",
        "scope": ["users"], "status": "complete", "taken_at": "2026-07-24T00:00:00Z",
        "tool_version": "0.1.0",
    })

    data = queries.list_profiles(conn, sid)
    assert data["total_profiles"] == 1
    p = data["profiles"][0]
    assert p["name"] == "Sales User"
    assert p["user_count"] == 1
    assert p["object_perm_count"] == 1
    assert p["system_perm_count"] == 1  # only granted=true stored
    assert p["has_modify_all_data"] is True


def test_field_perms_csv_ingest(conn: duckdb.DuckDBPyConnection, tmp_path: Path) -> None:
    csv = tmp_path / "fp.csv"
    csv.write_text(
        "ParentId,SobjectType,Field,PermissionsRead,PermissionsEdit\n"
        "0PS001,Account,Account.SSN__c,true,false\n"
        "0PS001,Account,Account.DOB__c,true,true\n"
    )
    ingest.insert_field_perms_csv(conn, "S1", [csv])
    rows = conn.execute(
        "SELECT field_name, p_read, p_edit, perm_mask FROM field_perms ORDER BY field_name"
    ).fetchall()
    assert rows[0] == ("DOB__c", True, True, 3)
    assert rows[1] == ("SSN__c", True, False, 1)
