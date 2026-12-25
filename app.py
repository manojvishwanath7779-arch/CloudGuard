"""CloudGuard web dashboard. Run: python app.py"""
import csv
import io
import json
import secrets
import sqlite3
import time
from pathlib import Path

from flask import Flask, Response, abort, redirect, render_template, request, session, url_for

from scan import CATEGORIES, POINTS, check, grade, score

HERE = Path(__file__).parent


def create_app(database=None):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=secrets.token_hex(32), MAX_CONTENT_LENGTH=200 * 1024)
    database = database or HERE / "history.db"

    def query(sql, args=()):
        con = sqlite3.connect(database)
        with con:
            cur = con.execute(sql, args)
            result = cur.fetchall() if cur.description else cur.lastrowid
        con.close()
        return result

    query("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, time TEXT,"
          " name TEXT, score INTEGER, findings TEXT)")

    def page(**extra):
        session.setdefault("csrf", secrets.token_hex(16))
        history = query("SELECT id, time, name, score FROM scans ORDER BY id DESC LIMIT 10")
        extra.setdefault("text", "")
        return render_template("index.html", history=history, **extra)

    def load(scan_id):
        rows = query("SELECT name, score, findings FROM scans WHERE id=?", (scan_id,))
        if not rows:
            abort(404)
        name, value, findings = rows[0]
        return name, value, json.loads(findings)

    @app.get("/")
    def home():
        sample = request.args.get("sample")
        files = {"unsafe": "config.json", "fixed": "config_secure.json"}
        text = (HERE / files[sample]).read_text(encoding="utf-8") if sample in files else ""
        return page(text=text)

    @app.post("/scan")
    def run_scan():
        if not secrets.compare_digest(request.form.get("csrf", "").encode(),
                                      session.get("csrf", "-").encode()):
            abort(400)
        upload = request.files.get("file")
        name, text = "pasted text", request.form.get("config", "")
        try:
            if upload and upload.filename:
                name, text = upload.filename, upload.read().decode("utf-8-sig")
            config = json.loads(text)
            if not isinstance(config, dict) or not set(config) & {"storage", "users", "firewall", "databases"}:
                raise ValueError
            found = check(config)
        except (ValueError, TypeError, KeyError, AttributeError):
            return page(text=text, error="That is not a valid configuration file. Try a sample.")
        scan_id = query("INSERT INTO scans(time,name,score,findings) VALUES(?,?,?,?)",
                        (time.strftime("%Y-%m-%d %H:%M:%S"), name, score(found), json.dumps(found)))
        return redirect(url_for("result", scan_id=scan_id))

    @app.get("/result/<int:scan_id>")
    def result(scan_id):
        name, value, found = load(scan_id)
        return page(result={
            "id": scan_id, "name": name, "score": value, "grade": grade(value), "found": found,
            "severity": {s: sum(f["severity"] == s for f in found) for s in POINTS},
            "category": {c: sum(f["category"] == c for f in found) for c in CATEGORIES}})

    @app.get("/result/<int:scan_id>/csv")
    def download(scan_id):
        _, _, found = load(scan_id)
        out = io.StringIO()
        writer = csv.writer(out)
        keys = ["severity", "category", "resource", "problem", "fix"]
        writer.writerow(keys)
        for f in found:
            # a leading quote stops spreadsheet programs running a cell as a formula
            writer.writerow("'" + f[k] if f[k][:1] in "=+-@" else f[k] for k in keys)
        return Response(out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=cloudguard_report.csv"})

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001)
