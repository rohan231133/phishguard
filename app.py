"""Flask web application for PhishGuard Sentinel."""

from pathlib import Path
from typing import Any

from flask import Flask, jsonify, redirect, render_template, request, url_for

from config import DATABASE_PATH
from phishguard.database import (
    clear_history,
    get_recent_scans,
    get_scan_by_id,
    get_stats,
    init_db,
    save_scan,
)
from phishguard.scorer import scan_url
from phishguard.url_analyzer import URLValidationError


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE_PATH=Path(DATABASE_PATH),
    )

    if test_config:
        app.config.update(test_config)

    db_path = app.config["DATABASE_PATH"]
    init_db(db_path)

    @app.after_request
    def add_security_headers(response):
        """Attach baseline browser security headers to every response."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/")
    def index():
        """Render the PhishGuard Sentinel scanner dashboard."""
        stats = get_stats(db_path)
        recent_scans = get_recent_scans(db_path, limit=8)
        return render_template(
            "index.html",
            stats=stats,
            recent_scans=recent_scans,
            error_message=None,
            submitted_url="",
        )

    @app.post("/scan")
    def scan_form():
        """Handle standard HTML form URL scan submissions."""
        raw_url = request.form.get("url", "")
        try:
            assessment = scan_url(raw_url)
        except URLValidationError as exc:
            stats = get_stats(db_path)
            recent_scans = get_recent_scans(db_path, limit=8)
            return (
                render_template(
                    "index.html",
                    stats=stats,
                    recent_scans=recent_scans,
                    error_message=str(exc),
                    submitted_url=raw_url,
                ),
                400,
            )

        scan_id = save_scan(db_path, assessment)
        return redirect(url_for("scan_result", scan_id=scan_id))

    @app.post("/api/scan")
    def scan_api():
        """JSON endpoint used by the animated frontend scanner and API clients."""
        payload = request.get_json(silent=True) or {}
        raw_url = payload.get("url", "")

        try:
            assessment = scan_url(raw_url)
        except URLValidationError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        scan_id = save_scan(db_path, assessment)
        return jsonify(
            {
                "ok": True,
                "scan_id": scan_id,
                "redirect_url": url_for("scan_result", scan_id=scan_id),
                "result": assessment.to_dict(),
            }
        )

    @app.get("/results/<int:scan_id>")
    def scan_result(scan_id: int):
        """Display the detailed threat assessment report for a saved scan."""
        scan = get_scan_by_id(db_path, scan_id)
        if scan is None:
            return render_template("not_found.html", scan_id=scan_id), 404
        return render_template("results.html", scan=scan)

    @app.get("/history")
    def history():
        """Display all recorded scans with client-side search and risk filtering."""
        scans = get_recent_scans(db_path, limit=100)
        stats = get_stats(db_path)
        cleared = request.args.get("cleared") == "1"
        return render_template(
            "history.html",
            scans=scans,
            stats=stats,
            cleared=cleared,
        )

    @app.post("/history/clear")
    def clear_scan_history():
        """Clear all saved scans from SQLite and redirect back."""
        clear_history(db_path)
        next_page = request.form.get("next", "history")
        if next_page == "index":
            return redirect(url_for("index"))
        return redirect(url_for("history", cleared="1"))

    @app.errorhandler(404)
    def handle_not_found(_error):
        return render_template("not_found.html", scan_id=None), 404

    return app


app = create_app()

if __name__ == "__main__":
    # Bound to localhost (127.0.0.1) with debug=False for safe local usage.
    app.run(host="127.0.0.1", port=5000, debug=False)
