"""SQLite persistence layer for PhishGuard scan history and statistics."""

from datetime import datetime
import json
from pathlib import Path
import sqlite3
from typing import Any

from phishguard.scorer import ScanAssessment

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    original_input TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    risk_slug TEXT NOT NULL,
    indicator_count INTEGER NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL,
    indicators_json TEXT NOT NULL,
    scanned_at TEXT NOT NULL
);
"""


def _connect(db_path: Path | str) -> sqlite3.Connection:
    """Open a SQLite connection with dictionary-like row access."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | str) -> None:
    """Create the database file and `scans` table if they do not exist."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with _connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()


def save_scan(db_path: Path | str, assessment: ScanAssessment) -> int:
    """Persist a completed `ScanAssessment` and return its new row ID."""
    payload = assessment.to_dict()
    details = {
        "scheme": payload["scheme"],
        "uses_https": payload["uses_https"],
        "is_ip_address": payload["is_ip_address"],
        "subdomain_count": payload["subdomain_count"],
        "url_length": payload["url_length"],
        "percent_encoded_count": payload["percent_encoded_count"],
        "has_punycode": payload["has_punycode"],
        "has_userinfo": payload["has_userinfo"],
        "disclaimer": payload["disclaimer"],
    }
    scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                original_input,
                normalized_url,
                hostname,
                risk_score,
                risk_level,
                risk_slug,
                indicator_count,
                summary,
                details_json,
                indicators_json,
                scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload["original_input"],
                payload["normalized_url"],
                payload["hostname"],
                payload["risk_score"],
                payload["risk_level"],
                payload["risk_slug"],
                len(payload["indicators"]),
                payload["summary"],
                json.dumps(details),
                json.dumps(payload["indicators"]),
                scanned_at,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a SQLite row into a template-friendly dictionary."""
    details = json.loads(row["details_json"])
    indicators = json.loads(row["indicators_json"])
    return {
        "id": row["id"],
        "original_input": row["original_input"],
        "normalized_url": row["normalized_url"],
        "hostname": row["hostname"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "risk_slug": row["risk_slug"],
        "indicator_count": row["indicator_count"],
        "summary": row["summary"],
        "scanned_at": row["scanned_at"],
        "indicators": indicators,
        **details,
    }


def get_recent_scans(db_path: Path | str, limit: int = 20) -> list[dict[str, Any]]:
    """Return the most recent scan records, newest first."""
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_scan_by_id(db_path: Path | str, scan_id: int) -> dict[str, Any] | None:
    """Return a single scan record by its primary key, or None if not found."""
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
    return _row_to_dict(row) if row else None


def get_stats(db_path: Path | str) -> dict[str, Any]:
    """Compute aggregate dashboard statistics from stored scan history."""
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(CASE WHEN risk_slug = 'high' THEN 1 ELSE 0 END), 0) AS high_risk_count,
                COALESCE(SUM(CASE WHEN risk_slug = 'medium' THEN 1 ELSE 0 END), 0) AS medium_risk_count,
                COALESCE(SUM(CASE WHEN risk_slug = 'low' THEN 1 ELSE 0 END), 0) AS low_risk_count,
                COALESCE(ROUND(AVG(risk_score)), 0) AS avg_score
            FROM scans
            """
        ).fetchone()

    return {
        "total_scans": int(row["total_scans"]),
        "high_risk_count": int(row["high_risk_count"]),
        "medium_risk_count": int(row["medium_risk_count"]),
        "low_risk_count": int(row["low_risk_count"]),
        "avg_score": int(row["avg_score"]),
    }


def clear_history(db_path: Path | str) -> int:
    """Delete all saved scan records and return the number of rows removed."""
    with _connect(db_path) as conn:
        cursor = conn.execute("DELETE FROM scans")
        conn.commit()
        return int(cursor.rowcount)
