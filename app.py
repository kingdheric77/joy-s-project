"""TaskScam Shield analyst dashboard (Flask).

Run:  python -m webapp.app            (development, http://127.0.0.1:5000)
      gunicorn -w 2 'webapp.app:create_app()'   (production, behind HTTPS)
"""
import csv
import io
import json
import secrets
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
from flask import (Flask, Response, abort, flash, g, redirect, render_template, request, send_file,
                   session, url_for)
from markupsafe import Markup, escape
from werkzeug.security import check_password_hash, generate_password_hash

from shield import config, db, rpz
from shield.detector import Detector
from shield.domainutil import is_valid_domain
from shield.features import CATEGORIES, DESCRIPTIONS, load_capture
from shield.model import ModelBundle
from shield.retrain import register_current, retrain
from shield.rules import load_list

MAX_FAILED = 5
LOCK_MINUTES = 15


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=config.SECRET_KEY,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,          # set True when served over HTTPS
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=200 * 1024 * 1024,
        DB_PATH=str(config.DB_PATH),
        BLOCKLIST=str(config.DATA_DIR / "threat_intel_blocklist.txt"),
        ALLOWLIST=str(config.DATA_DIR / "allowlist.txt"),
        IP2ASN=str(config.DATA_DIR / "ip2asn.csv"),
    )
    if test_config:
        app.config.update(test_config)
    db.init(app.config["DB_PATH"])
    register_current(app.config["DB_PATH"])

    # ------------------------------------------------------------ helpers
    def con():
        if "con" not in g:
            g.con = db.connect(app.config["DB_PATH"])
        return g.con

    @app.teardown_appcontext
    def close(_):
        c = g.pop("con", None)
        if c is not None:
            c.commit()
            c.close()

    def audit(event, target=None):
        db.audit(con(), session.get("uid"), event, target, request.remote_addr)

    def current_user():
        if "uid" not in session:
            return None
        return con().execute("SELECT * FROM analyst WHERE analyst_id=?", (session["uid"],)).fetchone()

    def login_required(role=None):
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                u = current_user()
                if u is None:
                    return redirect(url_for("login", next=request.path))
                if role and u["role"] != role:
                    audit("access_denied", request.path)
                    abort(403)
                g.user = u
                return fn(*a, **kw)
            return wrapper
        return deco

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    @app.before_request
    def checks():
        # Requests for a sinkholed domain arrive here via the RPZ CNAME: show the warning page.
        host = (request.host or "").split(":")[0].lower()
        if host and host not in ("127.0.0.1", "localhost") and is_valid_domain(host):
            from shield.domainutil import registered_domain
            row = con().execute("SELECT name FROM domain WHERE name=? AND status='sinkholed'", (registered_domain(host),)).fetchone()
            if row:
                return render_template("warning.html", domain=row["name"]), 451
        if request.method == "POST":
            tok = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not tok or not secrets.compare_digest(tok, session.get("csrf", "")):
                abort(400, "Invalid or missing CSRF token")
        session.permanent = True

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; form-action 'self'"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers.pop("Server", None)
        return resp

    @app.context_processor
    def inject():
        return {"csrf_token": csrf_token, "user": current_user(), "desc": DESCRIPTIONS, "now": datetime.now(timezone.utc)}

    app.jinja_env.filters["pct"] = lambda v: f"{float(v) * 100:.1f}%" if v is not None else "–"
    app.jinja_env.filters["num"] = lambda v: f"{v:,.0f}" if isinstance(v, (int, float)) else v
    app.jinja_env.filters["fmt"] = lambda v: ("–" if v is None else (f"{v:,.0f}" if abs(float(v)) >= 100 else f"{float(v):.3g}"))

    def detector():
        bundle = ModelBundle.load(config.MODEL_DIR / "model.joblib")
        from shield.rules import RuleEngine
        return Detector(bundle, RuleEngine(load_list(app.config["BLOCKLIST"]), load_list(app.config["ALLOWLIST"])),
                        app.config["DB_PATH"], app.config.get("RPZ_PATH"))

    # ------------------------------------------------------------ auth
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()[:50]
            password = request.form.get("password", "")
            u = con().execute("SELECT * FROM analyst WHERE username=?", (username,)).fetchone()
            nowt = datetime.now(timezone.utc)
            if u and u["locked_until"] and datetime.fromisoformat(u["locked_until"]) > nowt:
                db.audit(con(), u["analyst_id"], "login_locked", username, request.remote_addr)
                flash("Account temporarily locked after repeated failed logins. Try again later.", "error")
                return render_template("login.html"), 429
            if u and check_password_hash(u["password_hash"], password):
                session.clear()
                session["uid"] = u["analyst_id"]
                session["csrf"] = secrets.token_urlsafe(32)
                con().execute("UPDATE analyst SET failed_logins=0, locked_until=NULL, last_login=? WHERE analyst_id=?", (db.now(), u["analyst_id"]))
                db.audit(con(), u["analyst_id"], "login_success", username, request.remote_addr)
                nxt = request.args.get("next", "")
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("overview"))
            if u:
                fails = u["failed_logins"] + 1
                lock = (nowt + timedelta(minutes=LOCK_MINUTES)).isoformat() if fails >= MAX_FAILED else None
                con().execute("UPDATE analyst SET failed_logins=?, locked_until=? WHERE analyst_id=?", (0 if lock else fails, lock, u["analyst_id"]))
            db.audit(con(), u["analyst_id"] if u else None, "login_failed", username, request.remote_addr)
            flash("Invalid username or password.", "error")
            return render_template("login.html"), 401
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        audit("logout")
        session.clear()
        return redirect(url_for("login"))

    # ------------------------------------------------------------ overview
    @app.route("/")
    @login_required()
    def overview():
        c = con()
        latest = latest_predictions_sql()
        stats = c.execute(f"""SELECT COUNT(*) n, SUM(decision='scam') scam, SUM(decision='review') review,
                              SUM(decision='benign') benign FROM ({latest})""").fetchone()
        status = dict(c.execute("SELECT status, COUNT(*) FROM domain GROUP BY status").fetchall())
        conf = c.execute("SELECT SUM(action='confirm'), SUM(action='reject') FROM enforcement_action").fetchone()
        reviewed = (conf[0] or 0) + (conf[1] or 0)
        fp_rate = (conf[1] or 0) / reviewed if reviewed else None
        recent = c.execute(f"""SELECT d.name, d.status, p.scam_probability, p.decision, p.reason, p.top_features, p.created_at
                               FROM ({latest}) p JOIN domain d USING(domain_id)
                               WHERE p.decision IN ('scam','review') ORDER BY p.scam_probability DESC LIMIT 8""").fetchall()
        daily = c.execute("""SELECT substr(d.first_seen,1,10) day, SUM(p.decision='scam') s, SUM(p.decision='review') r, COUNT(*) n
                             FROM prediction p JOIN domain d USING(domain_id) GROUP BY day ORDER BY day DESC LIMIT 14""").fetchall()[::-1]
        tlds = c.execute("SELECT tld, COUNT(*) n FROM domain WHERE status='sinkholed' GROUP BY tld ORDER BY n DESC LIMIT 6").fetchall()
        reasons = dict(c.execute(f"SELECT reason, COUNT(*) FROM ({latest}) WHERE decision='scam' GROUP BY reason").fetchall())
        lat = c.execute("SELECT AVG(latency_ms), MAX(latency_ms) FROM prediction").fetchone()
        model = c.execute("SELECT * FROM model_version WHERE is_active=1").fetchone()
        return render_template("overview.html", stats=stats, status=status, fp_rate=fp_rate, reviewed=reviewed,
                               recent=[row_with_json(r) for r in recent], daily=daily, tlds=tlds, reasons=reasons,
                               lat=lat, model=model, chart=daily_chart(daily))

    def latest_predictions_sql():
        return "SELECT * FROM prediction WHERE prediction_id IN (SELECT MAX(prediction_id) FROM prediction GROUP BY domain_id)"

    def row_with_json(r):
        d = dict(r)
        for k in ("top_features", "features"):
            if k in d and d[k]:
                d[k] = json.loads(d[k])
        return d

    # ------------------------------------------------------------ alerts
    @app.route("/alerts")
    @login_required()
    def alerts():
        q = request.args.get("q", "").strip().lower()[:100]
        decision = request.args.get("decision", "flagged")
        status = request.args.get("status", "")
        page = max(1, request.args.get("page", 1, type=int))
        where, args = [], []
        if decision == "flagged":
            where.append("p.decision IN ('scam','review')")
        elif decision in ("scam", "review", "benign"):
            where.append("p.decision = ?"); args.append(decision)
        if status in ("active", "sinkholed", "allowed", "review"):
            where.append("d.status = ?"); args.append(status)
        if q:
            where.append("d.name LIKE ?"); args.append(f"%{q}%")
        w = ("WHERE " + " AND ".join(where)) if where else ""
        base = f"FROM ({latest_predictions_sql()}) p JOIN domain d USING(domain_id) {w}"
        total = con().execute(f"SELECT COUNT(*) {base}", args).fetchone()[0]
        rows = con().execute(f"SELECT d.name, d.status, d.label, d.first_seen, p.scam_probability, p.decision, p.reason, p.top_features {base} "
                             "ORDER BY p.scam_probability DESC, d.name LIMIT 25 OFFSET ?", args + [(page - 1) * 25]).fetchall()
        return render_template("alerts.html", rows=[row_with_json(r) for r in rows], total=total, page=page,
                               pages=max(1, -(-total // 25)), q=q, decision=decision, status=status)

    # ------------------------------------------------------------ domain detail
    @app.route("/domain/<name>")
    @login_required()
    def domain(name):
        d = con().execute("SELECT * FROM domain WHERE name=?", (name.lower(),)).fetchone()
        if not d:
            abort(404)
        preds = [row_with_json(r) for r in con().execute("SELECT * FROM prediction WHERE domain_id=? ORDER BY prediction_id DESC", (d["domain_id"],))]
        actions = con().execute("""SELECT a.*, an.username FROM enforcement_action a LEFT JOIN analyst an USING(analyst_id)
                                   WHERE domain_id=? ORDER BY action_id DESC""", (d["domain_id"],)).fetchall()
        infra = con().execute("""SELECT f.resp_ip, COUNT(*) n, t.issuer, t.ja4s FROM flow_record f LEFT JOIN tls_session t USING(flow_id)
                                 WHERE f.domain_id=? GROUP BY f.resp_ip, t.issuer, t.ja4s ORDER BY n DESC LIMIT 6""", (d["domain_id"],)).fetchall()
        neighbours = con().execute("""SELECT DISTINCT d2.name, d2.status FROM flow_record f1 JOIN flow_record f2 ON f1.resp_ip=f2.resp_ip
                                      JOIN domain d2 ON d2.domain_id=f2.domain_id WHERE f1.domain_id=? AND f2.domain_id<>?
                                      AND f1.resp_ip IN (SELECT resp_ip FROM flow_record GROUP BY resp_ip HAVING COUNT(DISTINCT domain_id) <= 50)
                                      LIMIT 12""", (d["domain_id"], d["domain_id"])).fetchall()
        p = preds[0] if preds else None
        return render_template("domain.html", d=d, p=p, preds=preds, actions=actions, infra=infra, neighbours=neighbours,
                               categories=CATEGORIES, contrib_chart=contrib_chart(p["top_features"]) if p and p["top_features"] else None)

    @app.route("/domain/<name>/action", methods=["POST"])
    @login_required()
    def domain_action(name):
        act = request.form.get("action")
        note = request.form.get("note", "").strip()[:255] or None
        d = con().execute("SELECT * FROM domain WHERE name=?", (name.lower(),)).fetchone()
        if not d or act not in ("confirm", "reject", "unblock", "allowlist", "sinkhole"):
            abort(400)
        pid = con().execute("SELECT MAX(prediction_id) FROM prediction WHERE domain_id=?", (d["domain_id"],)).fetchone()[0]
        upd = {"confirm": ("sinkholed", 1), "reject": ("allowed", 0), "unblock": ("active", d["label"]),
               "allowlist": ("allowed", 0), "sinkhole": ("sinkholed", d["label"])}[act]
        con().execute("UPDATE domain SET status=?, label=?, label_source=CASE WHEN ? IS NULL THEN label_source ELSE 'analyst' END WHERE domain_id=?",
                      (upd[0], upd[1], upd[1], d["domain_id"]))
        db.add_action(con(), d["domain_id"], act, pid, g.user["analyst_id"], note)
        audit(f"domain_{act}", d["name"])
        con().commit()
        info = detector().sync_rpz() if (config.MODEL_DIR / "model.joblib").exists() else rpz.write_zone([])
        flash(f"{d['name']}: {act} recorded. Sinkhole now holds {info['entries']} domain(s).", "ok")
        return redirect(url_for("domain", name=d["name"]))

    # ------------------------------------------------------------ sinkhole
    @app.route("/sinkhole")
    @login_required()
    def sinkhole():
        rows = con().execute("""SELECT d.name, d.tld, d.label, MAX(a.created_at) since, a.note FROM domain d
                                LEFT JOIN enforcement_action a ON a.domain_id=d.domain_id AND a.action IN ('sinkhole','confirm')
                                WHERE d.status='sinkholed' GROUP BY d.domain_id ORDER BY since DESC""").fetchall()
        zone = rpz.render_zone([r["name"] for r in rows])
        return render_template("sinkhole.html", rows=rows, zone_preview="\n".join(zone.splitlines()[:14]),
                               cname=config.SINKHOLE_CNAME, snippet=rpz.NAMED_CONF_SNIPPET)

    @app.route("/sinkhole/zone")
    @login_required()
    def zone_file():
        names = [r[0] for r in con().execute("SELECT name FROM domain WHERE status='sinkholed'")]
        audit("download_rpz")
        return Response(rpz.render_zone(names), mimetype="text/plain",
                        headers={"Content-Disposition": "attachment; filename=rpz.taskscam.zone"})

    @app.route("/sinkhole/nft")
    @login_required("admin")
    def nft_file():
        ips = [r[0] for r in con().execute("""SELECT DISTINCT f.resp_ip FROM flow_record f JOIN domain d USING(domain_id)
                                              WHERE d.status='sinkholed' AND d.label=1 AND f.resp_ip IN
                                              (SELECT resp_ip FROM flow_record GROUP BY resp_ip HAVING COUNT(DISTINCT domain_id) <= 5)""")]
        audit("download_nft")
        return Response(rpz.render_nft(ips), mimetype="text/plain", headers={"Content-Disposition": "attachment; filename=taskscam_block.nft"})

    # ------------------------------------------------------------ upload logs
    @app.route("/upload", methods=["GET", "POST"])
    @login_required()
    def upload():
        result = None
        if request.method == "POST":
            files = {k: request.files.get(k) for k in ("dns", "conn", "ssl", "whois")}
            if not all(files[k] and files[k].filename for k in ("dns", "conn", "ssl")):
                flash("Please choose the dns.log, conn.log and ssl.log files.", "error")
                return render_template("upload.html"), 400
            with tempfile.TemporaryDirectory() as tmp:
                for k, f in files.items():
                    if f and f.filename:
                        ext = ".csv" if k == "whois" else (".log.gz" if f.filename.endswith(".gz") else ".log")
                        f.save(Path(tmp) / f"{k}{ext}")
                try:
                    t = time.perf_counter()
                    dns, conn, ssl, whois = load_capture(tmp)
                    ip2asn = pd.read_csv(app.config["IP2ASN"]) if Path(app.config["IP2ASN"]).exists() else None
                    R, _ = detector().run(dns, conn, ssl, whois, ip2asn, source="upload")
                    secs = time.perf_counter() - t
                except Exception as e:  # parsing errors are shown, not raised
                    flash(f"Could not process the logs: {escape(str(e))[:200]}", "error")
                    return render_template("upload.html"), 400
            events = len(dns) + len(conn) + len(ssl)
            result = {"domains": len(R), "events": events, "seconds": secs, "eps": events / secs,
                      "counts": R["decision"].value_counts().to_dict(),
                      "top": R[R.decision != "benign"].sort_values("p", ascending=False).head(10).reset_index().to_dict("records")}
            audit("upload_logs", f"{events} events, {len(R)} domains")
        return render_template("upload.html", result=result)

    # ------------------------------------------------------------ model
    @app.route("/model")
    @login_required()
    def model_page():
        versions = [row_with_json(r) for r in con().execute("SELECT * FROM model_version ORDER BY trained_at DESC")]
        for v in versions:
            v["metrics"] = json.loads(v["metrics"]) if isinstance(v["metrics"], str) else v["metrics"]
        labelled = con().execute("SELECT SUM(label=1), SUM(label=0) FROM domain WHERE label_source='analyst'").fetchone()
        imp = None
        res = config.BASE_DIR / "results" / "results.json"
        if res.exists():
            imp = json.loads(res.read_text())["importance"]["gini"]
            imp = list(imp.items())[:12]
        return render_template("model.html", versions=versions, labelled=labelled, imp_chart=importance_chart(imp) if imp else None)

    @app.route("/model/retrain", methods=["POST"])
    @login_required("admin")
    def model_retrain():
        try:
            info = retrain(app.config["DB_PATH"])
            audit("model_retrain", info["version"])
            flash(f"Model {info['version']} trained in {info['seconds']} s: precision {info['precision']:.3f}, recall {info['recall']:.3f}, FPR {info['fpr']:.4f}. It is now active.", "ok")
        except Exception as e:
            flash(f"Retraining failed: {escape(str(e))[:200]}", "error")
        return redirect(url_for("model_page"))

    # ------------------------------------------------------------ reports
    @app.route("/reports")
    @login_required()
    def reports():
        period = request.args.get("period", "daily")
        fmt = "%Y-%W" if period == "weekly" else "%Y-%m-%d"
        rows = con().execute(f"""SELECT strftime('{fmt}', d.first_seen) period, COUNT(DISTINCT d.domain_id) scored,
                                 SUM(p.decision='scam') sinkholed, SUM(p.decision='review') review,
                                 SUM(p.reason='threat-intel') rule_hits, ROUND(AVG(p.latency_ms),1) latency
                                 FROM ({latest_predictions_sql()}) p JOIN domain d USING(domain_id)
                                 GROUP BY period ORDER BY period DESC LIMIT 60""").fetchall()
        acts = con().execute(f"SELECT strftime('{fmt}', created_at) period, action, COUNT(*) n FROM enforcement_action GROUP BY period, action").fetchall()
        amap = {}
        for r in acts:
            amap.setdefault(r["period"], {})[r["action"]] = r["n"]
        if request.args.get("export") == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["period", "domains_scored", "sinkholed", "sent_for_review", "threat_intel_hits", "mean_latency_ms"])
            for r in rows:
                w.writerow(list(r))
            audit("export_report", period)
            return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=taskscam_{period}_report.csv"})
        return render_template("reports.html", rows=rows, period=period, amap=amap)

    # ------------------------------------------------------------ admin
    @app.route("/admin/users", methods=["GET", "POST"])
    @login_required("admin")
    def users():
        if request.method == "POST":
            un = request.form.get("username", "").strip()
            fn = request.form.get("full_name", "").strip()
            role = request.form.get("role")
            pw = request.form.get("password", "")
            if not (3 <= len(un) <= 50 and un.isalnum() and fn and role in ("admin", "analyst") and len(pw) >= 10):
                flash("Username must be 3–50 letters or digits, and the password at least 10 characters.", "error")
            else:
                try:
                    con().execute("INSERT INTO analyst(username, full_name, role, password_hash, created_at) VALUES (?,?,?,?,?)",
                                  (un, fn[:100], role, generate_password_hash(pw), db.now()))
                    audit("user_create", un)
                    flash(f"User {un} created.", "ok")
                except Exception:
                    flash("That username already exists.", "error")
        rows = con().execute("SELECT username, full_name, role, last_login, created_at FROM analyst ORDER BY username").fetchall()
        return render_template("users.html", rows=rows)

    @app.route("/admin/audit")
    @login_required("admin")
    def audit_log():
        rows = con().execute("""SELECT a.*, an.username FROM audit_log a LEFT JOIN analyst an USING(analyst_id)
                                ORDER BY audit_id DESC LIMIT 200""").fetchall()
        return render_template("audit.html", rows=rows)

    # ------------------------------------------------------------ public
    @app.route("/warning")
    def warning():
        d = request.args.get("d", "")
        return render_template("warning.html", domain=d if is_valid_domain(d) else None)

    @app.route("/healthz")
    def healthz():
        return {"status": "ok", "model": (config.MODEL_DIR / "model.joblib").exists()}

    @app.errorhandler(403)
    def e403(e):
        return render_template("error.html", code=403, msg="You do not have permission to view this page."), 403

    @app.errorhandler(404)
    def e404(e):
        return render_template("error.html", code=404, msg="Page not found."), 404

    @app.errorhandler(400)
    def e400(e):
        return render_template("error.html", code=400, msg=getattr(e, "description", "Bad request")), 400

    return app


# ---------------------------------------------------------------- small SVG charts
def daily_chart(rows, w=620, h=190):
    if not rows:
        return None
    m = max(max(r["s"] + r["r"] for r in rows), 1)
    bw = (w - 40) / len(rows)
    parts = [f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="Detections per day">']
    for i, r in enumerate(rows):
        x = 30 + i * bw
        hs = (h - 40) * r["s"] / m
        hr = (h - 40) * r["r"] / m
        parts.append(f'<rect x="{x + 3:.1f}" y="{h - 22 - hs:.1f}" width="{bw - 6:.1f}" height="{hs:.1f}" class="bar-scam"><title>{r["day"]}: {r["s"]} sinkholed</title></rect>')
        parts.append(f'<rect x="{x + 3:.1f}" y="{h - 22 - hs - hr:.1f}" width="{bw - 6:.1f}" height="{hr:.1f}" class="bar-review"><title>{r["day"]}: {r["r"]} for review</title></rect>')
        if r["s"]:
            parts.append(f'<text x="{x + bw / 2:.1f}" y="{h - 26 - hs - hr:.1f}" class="lbl" text-anchor="middle">{r["s"] + r["r"]}</text>')
        parts.append(f'<text x="{x + bw / 2:.1f}" y="{h - 6}" class="axis" text-anchor="middle">{r["day"][5:]}</text>')
    parts.append(f'<line x1="28" x2="{w - 8}" y1="{h - 22}" y2="{h - 22}" class="base"/></svg>')
    return Markup("".join(parts))


def contrib_chart(top, w=520):
    rows = top[:6]
    h = 28 * len(rows) + 10
    m = max(abs(r["contribution"]) for r in rows) or 1
    mid = 300
    parts = [f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="Feature contributions">']
    for i, r in enumerate(rows):
        y = 6 + i * 28
        L = (w - mid - 50) * abs(r["contribution"]) / m
        cls = "bar-scam" if r["contribution"] > 0 else "bar-ok"
        x = mid if r["contribution"] > 0 else mid - L
        label = escape(DESCRIPTIONS.get(r["feature"], r["feature"]))
        parts.append(f'<text x="{mid - 8 - (0 if r["contribution"] > 0 else L)}" y="{y + 15}" class="axis" text-anchor="end">{label}</text>')
        parts.append(f'<rect x="{x:.1f}" y="{y + 2}" width="{max(L, 1):.1f}" height="17" rx="3" class="{cls}"/>')
        parts.append(f'<text x="{(x + L + 5) if r["contribution"] > 0 else (x - 5):.1f}" y="{y + 15}" class="lbl" text-anchor="{"start" if r["contribution"] > 0 else "end"}">{r["contribution"]:+.3f}</text>')
    parts.append(f'<line x1="{mid}" x2="{mid}" y1="0" y2="{h}" class="base"/></svg>')
    return Markup("".join(parts))


def importance_chart(items, w=560):
    h = 24 * len(items) + 8
    m = max(v for _, v in items)
    parts = [f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="Feature importance">']
    for i, (k, v) in enumerate(items):
        y = 4 + i * 24
        L = (w - 300) * v / m
        parts.append(f'<text x="245" y="{y + 14}" class="axis" text-anchor="end">{escape(DESCRIPTIONS.get(k, k))}</text>')
        parts.append(f'<rect x="252" y="{y + 2}" width="{L:.1f}" height="15" rx="3" class="bar-navy"/>')
        parts.append(f'<text x="{256 + L:.1f}" y="{y + 14}" class="lbl">{v:.3f}</text>')
    parts.append("</svg>")
    return Markup("".join(parts))


if __name__ == "__main__":
    create_app().run(debug=False, host="127.0.0.1", port=5000)
