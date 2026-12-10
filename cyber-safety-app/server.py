"""HTTP server and SQLite persistence for the Digital Fraud Awareness & Cyber Safety app."""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import sqlite3
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fraud_engine import (
    CYBER_HYGIENE_ITEMS,
    EMERGENCY_PLAYBOOK,
    QUIZ_SCENARIOS,
    SCAM_ENCYCLOPEDIA,
    analyze_content,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DEFAULT_DB_PATH = BASE_DIR / "cyber_safety.db"


class Storage:
    """Thread-safe SQLite storage helper for user safety readiness and activity logs."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS quiz_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    correct_count INTEGER NOT NULL,
                    total_count INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS checklist_state (
                    item_id TEXT PRIMARY KEY,
                    completed INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scan_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    snippet TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            for item in CYBER_HYGIENE_ITEMS:
                conn.execute(
                    "INSERT OR IGNORE INTO checklist_state (item_id, completed) VALUES (?, 0)",
                    (item["id"],),
                )

    def record_scan(self, result: dict[str, Any], raw_text: str) -> None:
        snippet = raw_text.strip().replace("\n", " ")[:100]
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO scan_logs (risk_score, risk_level, snippet, created_at) VALUES (?, ?, ?, ?)",
                (result["risk_score"], result["risk_level"], snippet, now),
            )

    def record_quiz_score(self, correct_count: int, total_count: int) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO quiz_results (correct_count, total_count, created_at) VALUES (?, ?, ?)",
                (correct_count, total_count, now),
            )

    def set_checklist_item(self, item_id: str, completed: bool) -> bool:
        valid_ids = {item["id"] for item in CYBER_HYGIENE_ITEMS}
        if item_id not in valid_ids:
            return False
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO checklist_state (item_id, completed) VALUES (?, ?) "
                "ON CONFLICT(item_id) DO UPDATE SET completed = excluded.completed",
                (item_id, 1 if completed else 0),
            )
        return True

    def get_dashboard_state(self) -> dict[str, Any]:
        with self._connect() as conn:
            checklist_rows = conn.execute(
                "SELECT item_id, completed FROM checklist_state"
            ).fetchall()
            completed_map = {row["item_id"]: bool(row["completed"]) for row in checklist_rows}

            latest_quiz = conn.execute(
                "SELECT correct_count, total_count, created_at FROM quiz_results ORDER BY id DESC LIMIT 1"
            ).fetchone()
            best_quiz = conn.execute(
                "SELECT MAX(CAST(correct_count AS FLOAT) / NULLIF(total_count, 0)) AS best_ratio FROM quiz_results"
            ).fetchone()
            scan_count_row = conn.execute(
                "SELECT COUNT(*) AS total_scans, SUM(CASE WHEN risk_score >= 40 THEN 1 ELSE 0 END) AS high_risk_scans FROM scan_logs"
            ).fetchone()
            recent_scans = conn.execute(
                "SELECT risk_score, risk_level, snippet, created_at FROM scan_logs ORDER BY id DESC LIMIT 5"
            ).fetchall()

        checklist_items = [
            {
                **item,
                "completed": completed_map.get(item["id"], False),
            }
            for item in CYBER_HYGIENE_ITEMS
        ]
        completed_count = sum(1 for i in checklist_items if i["completed"])
        hygiene_pct = round((completed_count / len(checklist_items)) * 100) if checklist_items else 0

        best_quiz_pct = round((best_quiz["best_ratio"] or 0.0) * 100)
        # Readiness combines hygiene checklist (60%) and best quiz score (40%)
        readiness_score = round(hygiene_pct * 0.6 + best_quiz_pct * 0.4)

        return {
            "readiness_score": readiness_score,
            "hygiene_completed": completed_count,
            "hygiene_total": len(checklist_items),
            "checklist": checklist_items,
            "best_quiz_pct": best_quiz_pct,
            "latest_quiz": dict(latest_quiz) if latest_quiz else None,
            "total_scans": scan_count_row["total_scans"] or 0,
            "high_risk_scans": scan_count_row["high_risk_scans"] or 0,
            "recent_scans": [dict(r) for r in recent_scans],
        }


def make_handler(storage: Storage, static_dir: Path = STATIC_DIR) -> type[BaseHTTPRequestHandler]:
    """Create a request handler bound to the provided Storage and static directory."""

    class CyberSafetyHandler(BaseHTTPRequestHandler):
        server_version = "CyberShield/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep server output concise unless debugging.
            pass

        def _send_json(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length <= 0 or length > 65536:
                raise ValueError("Request body must be between 1 and 65536 bytes.")
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("Invalid JSON payload.") from exc
            if not isinstance(data, dict):
                raise ValueError("JSON payload must be an object.")
            return data

        def _serve_static(self, req_path: str) -> None:
            rel = "index.html" if req_path in ("/", "") else req_path.lstrip("/")
            target = (static_dir / rel).resolve()
            static_root = static_dir.resolve()
            if static_root not in target.parents and target != static_root:
                self._send_json({"error": "Forbidden"}, HTTPStatus.FORBIDDEN)
                return
            if not target.is_file():
                self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
                return

            mime_type, _ = mimetypes.guess_type(str(target))
            content = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime_type or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/health":
                self._send_json({"status": "ok", "app": "CyberShield"})
            elif path == "/api/scams":
                self._send_json({"scams": SCAM_ENCYCLOPEDIA})
            elif path == "/api/quiz":
                self._send_json({"scenarios": QUIZ_SCENARIOS})
            elif path == "/api/emergency":
                self._send_json(EMERGENCY_PLAYBOOK)
            elif path == "/api/state":
                self._send_json(storage.get_dashboard_state())
            elif not path.startswith("/api/"):
                self._serve_static(path)
            else:
                self._send_json({"error": "Endpoint not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/analyze":
                text = body.get("text", "")
                if not isinstance(text, str):
                    self._send_json({"error": "'text' must be a string."}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    result = analyze_content(text)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                    return
                storage.record_scan(result, text)
                self._send_json(result)

            elif path == "/api/quiz/score":
                correct = body.get("correct_count")
                total = body.get("total_count")
                if (
                    isinstance(correct, bool)
                    or isinstance(total, bool)
                    or not isinstance(correct, int)
                    or not isinstance(total, int)
                    or total <= 0
                    or correct < 0
                    or correct > total
                ):
                    self._send_json({"error": "Invalid quiz score payload."}, HTTPStatus.BAD_REQUEST)
                    return
                storage.record_quiz_score(correct, total)
                self._send_json(storage.get_dashboard_state())

            elif path == "/api/checklist":
                item_id = body.get("item_id")
                completed = body.get("completed")
                if not isinstance(item_id, str) or not isinstance(completed, bool):
                    self._send_json({"error": "Invalid checklist payload."}, HTTPStatus.BAD_REQUEST)
                    return
                if not storage.set_checklist_item(item_id, completed):
                    self._send_json({"error": "Unknown checklist item."}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json(storage.get_dashboard_state())

            else:
                self._send_json({"error": "Endpoint not found"}, HTTPStatus.NOT_FOUND)

    return CyberSafetyHandler


def create_server(host: str = "127.0.0.1", port: int = 8080, db_path: Path = DEFAULT_DB_PATH) -> ThreadingHTTPServer:
    storage = Storage(db_path=db_path)
    handler = make_handler(storage=storage)
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run CyberShield Digital Fraud Awareness App")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args()

    server = create_server(host=args.host, port=args.port)
    print(f"CyberShield running at http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CyberShield...", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
