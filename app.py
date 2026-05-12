from flask import Flask, render_template, request, jsonify, send_file
from flask_socketio import SocketIO
import wp_tools
import exploit_engine
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
)
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
import subprocess
import threading
import uuid
import json
import os
import re
from datetime import datetime
from io import BytesIO

app = Flask(__name__)
app.config["SECRET_KEY"] = os.urandom(24).hex()
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

_scans    = {}
_bf_scans = {}

# ── APScheduler ────────────────────────────────────────────────────────────────
_bg_sched = BackgroundScheduler(daemon=True)
_bg_sched.start()

SCAN_MODES = {
    "quick": {
        "label": "Quick Scan", "icon": "bi-lightning-charge", "color": "success",
        "desc": "WordPress version & known CVEs only — fastest",
        "flags": [],
    },
    "standard": {
        "label": "Standard Scan", "icon": "bi-search", "color": "info",
        "desc": "Passive plugin & theme enumeration + users",
        "flags": ["--enumerate", "p,t,u"],
    },
    "full": {
        "label": "Full Scan", "icon": "bi-shield-shaded", "color": "warning",
        "desc": "All plugins, all themes, users — mixed detection",
        "flags": ["--enumerate", "ap,at,u"],
    },
    "aggressive": {
        "label": "Aggressive Scan", "icon": "bi-radioactive", "color": "danger",
        "desc": "Max enumeration + aggressive detection + config backups (slow)",
        "flags": [
            "--enumerate", "ap,at,u,tt,cb,dbe",
            "--plugins-detection", "aggressive",
            "--themes-detection", "aggressive",
        ],
    },
}

PROGRESS_MAP = [
    (r"\[.?\]\s*URL:",              5,  "Connecting to target"),
    (r"Interesting Finding",       15,  "Checking interesting findings"),
    (r"WordPress version",         25,  "Version detected"),
    (r"theme in use",              35,  "Theme detection"),
    (r"Enumerating.*[Pp]lugin",   45,  "Enumerating plugins"),
    (r"Checking [Pp]lugin",        55,  "Checking plugin versions"),
    (r"Enumerating.*[Tt]heme",    65,  "Enumerating themes"),
    (r"Checking [Tt]heme",         72,  "Checking theme versions"),
    (r"Enumerating [Uu]ser",       80,  "User enumeration"),
    (r"Timthumbs",                 85,  "Timthumbs scan"),
    (r"Config [Bb]ackup",          90,  "Config backups"),
    (r"DB [Ee]xport",              93,  "DB exports"),
    (r"Finished:",                 99,  "Finishing"),
]

_ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def _strip(text):
    return _ANSI_RE.sub("", text)


def _make_record(scan_id, target, mode):
    return {
        "id": scan_id, "target": target, "mode": mode,
        "mode_label": SCAN_MODES[mode]["label"],
        "status": "starting",
        "started_at": datetime.now().isoformat(),
        "completed_at": None,
        "process": None,
        "stop_event": threading.Event(),
        "cli_output": [], "json_data": None,
        "reports_ready": False, "error": None,
    }


def _build_extra_flags(opts):
    extra = []
    if opts.get("disable_tls"):
        extra.append("--disable-tls-checks")
    if opts.get("force"):
        extra.append("--force")
    if opts.get("random_agent"):
        extra.append("--random-user-agent")
    if opts.get("proxy"):
        extra += ["--proxy", opts["proxy"].strip()]
    return extra


def _emit_progress(scan_id, line):
    for pattern, pct, label in PROGRESS_MAP:
        if re.search(pattern, line, re.IGNORECASE):
            socketio.emit("scan_progress", {"id": scan_id, "pct": pct, "label": label})
            break


# ── Scanner thread ─────────────────────────────────────────────────────────────

def _run(scan_id, target, mode, api_token, opts):
    rec = _scans[scan_id]
    base_flags = SCAN_MODES[mode]["flags"] + _build_extra_flags(opts)

    cmd = ["wpscan", "--url", target, "--no-update", "--format", "cli-no-colour"] + base_flags
    if api_token:
        cmd += ["--api-token", api_token]

    socketio.emit("scan_line", {"id": scan_id, "line": f"[*] Command: {' '.join(cmd)}\n"})

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        rec["process"] = proc
        rec["status"] = "running"
        socketio.emit("scan_status", {"id": scan_id, "status": "running"})

        for raw in proc.stdout:
            if rec["stop_event"].is_set():
                proc.terminate()
                break
            line = _strip(raw.rstrip("\n"))
            rec["cli_output"].append(line)
            socketio.emit("scan_line", {"id": scan_id, "line": line})
            _emit_progress(scan_id, line)

        proc.wait()
        rec["exit_code"] = proc.returncode

    except Exception as exc:
        rec["status"] = "error"
        rec["error"] = str(exc)
        socketio.emit("scan_status", {"id": scan_id, "status": "error", "msg": str(exc)})
        return

    if rec["stop_event"].is_set():
        rec["status"] = "stopped"
        socketio.emit("scan_status", {"id": scan_id, "status": "stopped"})
        _save_txt(rec)
        return

    _save_txt(rec)

    if rec.get("exit_code") == 4:
        socketio.emit("scan_line", {"id": scan_id,
            "line": "\n[!] WPScan exited with error (code 4). Try enabling 'Force scan' in Advanced Options."})
        rec["json_data"] = _cli_fallback_json(rec, target, mode)
        _finish_scan(scan_id, rec)
        return

    rec["status"] = "generating"
    socketio.emit("scan_status", {"id": scan_id, "status": "generating"})
    socketio.emit("scan_line", {"id": scan_id, "line": "\n[*] Generating structured reports…"})
    socketio.emit("scan_progress", {"id": scan_id, "pct": 100, "label": "Generating reports"})

    json_cmd = ["wpscan", "--url", target, "--no-update", "--format", "json"] + base_flags
    if api_token:
        json_cmd += ["--api-token", api_token]

    try:
        jp = subprocess.run(json_cmd, capture_output=True, text=True, timeout=600)
        raw_json = (jp.stdout or "").strip()
        if jp.stderr and jp.stderr.strip():
            for err_line in jp.stderr.splitlines():
                clean = _strip(err_line)
                if clean:
                    socketio.emit("scan_line", {"id": scan_id, "line": f"[!] {clean}"})
        json_data = json.loads(raw_json) if raw_json else {}
    except json.JSONDecodeError as exc:
        socketio.emit("scan_line", {"id": scan_id,
            "line": f"\n[!] JSON parse error: {exc} — using CLI fallback"})
        json_data = _cli_fallback_json(rec, target, mode)
    except Exception as exc:
        socketio.emit("scan_line", {"id": scan_id, "line": f"\n[!] Report error: {exc}"})
        json_data = _cli_fallback_json(rec, target, mode)

    rec["json_data"] = json_data
    _finish_scan(scan_id, rec)


def _finish_scan(scan_id, rec):
    json_path = os.path.join(REPORTS_DIR, f"{scan_id}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(rec["json_data"], f, indent=2)

    rec["status"] = "done"
    rec["completed_at"] = datetime.now().isoformat()
    rec["reports_ready"] = True

    s = _summary(rec["json_data"])
    socketio.emit("scan_chart", {
        "id": scan_id,
        "vuln_components": [
            len(s["wp_vulns"]),
            sum(len(p["vulns"]) for p in s["plugins"]),
            sum(len(t["vulns"]) for t in s["themes"]),
        ],
        "plugin_status": [
            sum(1 for p in s["plugins"] if p["vulns"]),
            sum(1 for p in s["plugins"] if not p["vulns"]),
        ],
        "theme_status": [
            sum(1 for t in s["themes"] if t["vulns"]),
            sum(1 for t in s["themes"] if not t["vulns"]),
        ],
        "users": len(s["users"]),
        "wp_version": s["wp_version"],
        "total_vulns": s["vuln_count"],
    })

    socketio.emit("scan_status", {"id": scan_id, "status": "done",
                                  "completed_at": rec["completed_at"]})
    socketio.emit("scan_line", {"id": scan_id, "line": "\n[✓] Reports ready — JSON / HTML / PDF"})


def _save_txt(rec):
    with open(os.path.join(REPORTS_DIR, f"{rec['id']}.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(rec["cli_output"]))


def _cli_fallback_json(rec, target, mode):
    text = "\n".join(rec.get("cli_output", []))
    wp_ver = None
    m = re.search(r"WordPress version (\S+)", text)
    if m:
        wp_ver = m.group(1)
    users = re.findall(r"^\s*\[[\+i]\]\s+(\w+)\s*$", text, re.MULTILINE)
    interesting = [{"to_s": l.strip()} for l in rec.get("cli_output", [])
                   if re.match(r"^\s*\[[\+i!\*]\]", l)]
    return {
        "_source": "cli_fallback", "target_url": target,
        "version": {"number": wp_ver, "status": "unknown"} if wp_ver else None,
        "plugins": {}, "themes": {},
        "users": {u: {} for u in set(users)},
        "interesting_findings": interesting,
    }


# ── Brute force ────────────────────────────────────────────────────────────────

def _run_bf(bf_id, target, usernames, wordlist, api_token, opts):
    rec = _bf_scans[bf_id]
    cmd = ["wpscan", "--url", target, "--no-update",
           "--passwords", wordlist, "--format", "cli-no-colour"]
    if usernames:
        cmd += ["--usernames", usernames]
    if api_token:
        cmd += ["--api-token", api_token]
    cmd += _build_extra_flags(opts)

    socketio.emit("bf_status", {"id": bf_id, "status": "running"})
    socketio.emit("bf_line", {"id": bf_id, "line": f"[*] Command: {' '.join(cmd)}\n"})
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        rec["process"] = proc
        for raw in proc.stdout:
            if rec["stop_event"].is_set():
                proc.terminate()
                break
            line = _strip(raw.rstrip("\n"))
            socketio.emit("bf_line", {"id": bf_id, "line": line})
        proc.wait()
        rec["status"] = "done"
        socketio.emit("bf_status", {"id": bf_id, "status": "done"})
    except Exception as exc:
        rec["status"] = "error"
        socketio.emit("bf_status", {"id": bf_id, "status": "error", "msg": str(exc)})


def _sched_run(target, mode, api_token, opts):
    scan_id = uuid.uuid4().hex[:8]
    rec = _make_record(scan_id, target, mode)
    _scans[scan_id] = rec
    socketio.emit("scheduled_scan_started", {"scan_id": scan_id, "target": target})
    _run(scan_id, target, mode, api_token, opts)


# ── Flask routes ───────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html", modes=SCAN_MODES)


@app.route("/api/scan/start", methods=["POST"])
def api_start():
    data = request.get_json(force=True) or {}
    target    = (data.get("target") or "").strip()
    mode      = data.get("mode", "quick")
    api_token = (data.get("api_token") or "").strip() or None
    opts      = data.get("opts") or {}
    if not target:
        return jsonify({"error": "Target URL is required"}), 400
    if mode not in SCAN_MODES:
        return jsonify({"error": "Invalid scan mode"}), 400
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    scan_id = uuid.uuid4().hex[:8]
    rec = _make_record(scan_id, target, mode)
    _scans[scan_id] = rec
    threading.Thread(target=_run, args=(scan_id, target, mode, api_token, opts), daemon=True).start()
    return jsonify({"id": scan_id, "target": target, "mode": mode})


@app.route("/api/scan/<scan_id>/stop", methods=["POST"])
def api_stop(scan_id):
    rec = _scans.get(scan_id)
    if not rec:
        return jsonify({"error": "Not found"}), 404
    rec["stop_event"].set()
    p = rec.get("process")
    if p:
        try: p.terminate()
        except: pass
    return jsonify({"ok": True})


@app.route("/api/history")
def api_history():
    out = []
    for rec in reversed(list(_scans.values())):
        out.append({
            "id": rec["id"], "target": rec["target"],
            "mode": rec["mode"], "mode_label": rec["mode_label"],
            "status": rec["status"], "started_at": rec["started_at"],
            "completed_at": rec["completed_at"], "reports_ready": rec["reports_ready"],
        })
    return jsonify(out[:30])


@app.route("/api/reports/<scan_id>/json")
def dl_json(scan_id):
    path = os.path.join(REPORTS_DIR, f"{scan_id}.json")
    if not os.path.exists(path):
        return jsonify({"error": "Not found"}), 404
    return send_file(path, mimetype="application/json", as_attachment=True,
                     download_name=f"wpscan_{scan_id}.json")


@app.route("/api/reports/<scan_id>/html")
def dl_html(scan_id):
    rec = _scans.get(scan_id)
    if not rec or not rec.get("json_data"):
        return jsonify({"error": "Report not ready"}), 404
    html = _html_report(rec)
    return send_file(BytesIO(html.encode("utf-8")), mimetype="text/html",
                     as_attachment=True, download_name=f"wpscan_{scan_id}.html")


@app.route("/api/reports/<scan_id>/pdf")
def dl_pdf(scan_id):
    rec = _scans.get(scan_id)
    if not rec or not rec.get("json_data"):
        return jsonify({"error": "Report not ready"}), 404
    pdf = _pdf_report(rec)
    return send_file(BytesIO(pdf), mimetype="application/pdf",
                     as_attachment=True, download_name=f"wpscan_{scan_id}.pdf")


@app.route("/api/diff/<id1>/<id2>")
def api_diff(id1, id2):
    def load(sid):
        path = os.path.join(REPORTS_DIR, f"{sid}.json")
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        rec = _scans.get(sid)
        return rec["json_data"] if rec and rec.get("json_data") else {}

    d1, d2 = load(id1), load(id2)
    s1, s2 = _summary(d1), _summary(d2)
    p1 = {p["slug"] for p in s1["plugins"]}
    p2 = {p["slug"] for p in s2["plugins"]}
    t1 = {t["slug"] for t in s1["themes"]}
    t2 = {t["slug"] for t in s2["themes"]}
    u1, u2 = set(s1["users"]), set(s2["users"])
    r1, r2 = _scans.get(id1, {}), _scans.get(id2, {})
    return jsonify({
        "scan1": {"id": id1, "target": r1.get("target", id1), "started_at": r1.get("started_at", "")},
        "scan2": {"id": id2, "target": r2.get("target", id2), "started_at": r2.get("started_at", "")},
        "plugins": {"added": sorted(p2-p1), "removed": sorted(p1-p2), "common": sorted(p1&p2)},
        "themes":  {"added": sorted(t2-t1), "removed": sorted(t1-t2)},
        "users":   {"added": sorted(u2-u1), "removed": sorted(u1-u2)},
        "vuln_delta": s2["vuln_count"] - s1["vuln_count"],
        "wp_version": {
            "before": s1["wp_version"], "after": s2["wp_version"],
            "changed": s1["wp_version"] != s2["wp_version"],
        },
    })


@app.route("/api/scan/batch", methods=["POST"])
def api_batch():
    data = request.get_json(force=True) or {}
    targets   = [t.strip() for t in (data.get("targets") or "").splitlines() if t.strip()]
    mode      = data.get("mode", "quick")
    api_token = (data.get("api_token") or "").strip() or None
    opts      = data.get("opts") or {}
    if not targets:
        return jsonify({"error": "No targets provided"}), 400
    if mode not in SCAN_MODES:
        return jsonify({"error": "Invalid mode"}), 400
    batch_id = uuid.uuid4().hex[:8]

    def run_batch():
        for i, t in enumerate(targets):
            if not t.startswith(("http://", "https://")):
                t = "https://" + t
            socketio.emit("batch_progress", {
                "batch_id": batch_id, "current": i + 1,
                "total": len(targets), "target": t,
            })
            scan_id = uuid.uuid4().hex[:8]
            rec = _make_record(scan_id, t, mode)
            _scans[scan_id] = rec
            _run(scan_id, t, mode, api_token, opts)
        socketio.emit("batch_done", {"batch_id": batch_id, "total": len(targets)})

    threading.Thread(target=run_batch, daemon=True).start()
    return jsonify({"batch_id": batch_id, "total": len(targets)})


@app.route("/api/wpscan/update", methods=["POST"])
def api_update():
    def run_update():
        socketio.emit("update_started", {})
        try:
            proc = subprocess.Popen(["wpscan", "--update"],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, bufsize=1)
            for raw in proc.stdout:
                line = _strip(raw.rstrip("\n"))
                if line:
                    socketio.emit("update_line", {"line": line})
            proc.wait()
            socketio.emit("update_done", {"exit_code": proc.returncode})
        except Exception as exc:
            socketio.emit("update_done", {"error": str(exc)})
    threading.Thread(target=run_update, daemon=True).start()
    return jsonify({"ok": True})


@app.route("/api/scheduler/jobs", methods=["GET"])
def sched_list():
    out = []
    for job in _bg_sched.get_jobs():
        out.append({
            "id": job.id, "name": job.name,
            "next_run": job.next_run_time.isoformat() if job.next_run_time else None,
        })
    return jsonify(out)


@app.route("/api/scheduler/jobs", methods=["POST"])
def sched_add():
    data      = request.get_json(force=True) or {}
    target    = (data.get("target") or "").strip()
    mode      = data.get("mode", "quick")
    stype     = data.get("stype", "once")
    sval      = (data.get("sval") or "").strip()
    api_token = (data.get("api_token") or "").strip() or None
    opts      = data.get("opts") or {}
    if not target:
        return jsonify({"error": "Target required"}), 400
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    jid = uuid.uuid4().hex[:8]
    try:
        if stype == "once":
            trigger = DateTrigger(run_date=datetime.fromisoformat(sval))
        elif stype == "daily":
            h, m = map(int, sval.split(":"))
            trigger = CronTrigger(hour=h, minute=m)
        elif stype == "weekly":
            parts = sval.split()
            h, m  = map(int, parts[1].split(":"))
            trigger = CronTrigger(day_of_week=parts[0].lower()[:3], hour=h, minute=m)
        else:
            return jsonify({"error": "Unknown schedule type"}), 400
        _bg_sched.add_job(
            _sched_run, trigger,
            args=[target, mode, api_token, opts],
            id=jid, name=f"{target} [{mode}]",
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400
    job = _bg_sched.get_job(jid)
    return jsonify({
        "id": jid, "target": target,
        "next_run": job.next_run_time.isoformat() if job and job.next_run_time else None,
    })


@app.route("/api/scheduler/jobs/<jid>", methods=["DELETE"])
def sched_del(jid):
    try:
        _bg_sched.remove_job(jid)
        return jsonify({"ok": True})
    except Exception:
        return jsonify({"error": "Job not found"}), 404


@app.route("/api/bruteforce/start", methods=["POST"])
def bf_start():
    data      = request.get_json(force=True) or {}
    target    = (data.get("target") or "").strip()
    usernames = (data.get("usernames") or "").strip()
    wordlist  = (data.get("wordlist") or "/usr/share/wordlists/rockyou.txt").strip()
    api_token = (data.get("api_token") or "").strip() or None
    opts      = data.get("opts") or {}
    if not target:
        return jsonify({"error": "Target required"}), 400
    if not os.path.exists(wordlist):
        return jsonify({"error": f"Wordlist not found: {wordlist}"}), 400
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    bf_id = uuid.uuid4().hex[:8]
    _bf_scans[bf_id] = {"stop_event": threading.Event(), "status": "running", "process": None}
    threading.Thread(target=_run_bf, args=(bf_id, target, usernames, wordlist, api_token, opts),
                     daemon=True).start()
    return jsonify({"id": bf_id, "target": target})


@app.route("/api/bruteforce/<bf_id>/stop", methods=["POST"])
def bf_stop_route(bf_id):
    rec = _bf_scans.get(bf_id)
    if not rec:
        return jsonify({"error": "Not found"}), 404
    rec["stop_event"].set()
    p = rec.get("process")
    if p:
        try: p.terminate()
        except: pass
    return jsonify({"ok": True})


# ── Report helpers ─────────────────────────────────────────────────────────────

def _summary(data: dict) -> dict:
    s = {}
    wp = data.get("version") or {}
    s["wp_version"] = wp.get("number") or "Unknown"
    s["wp_status"]  = wp.get("status") or ""
    s["wp_vulns"]   = wp.get("vulnerabilities") or []

    s["plugins"] = []
    for slug, info in (data.get("plugins") or {}).items():
        s["plugins"].append({
            "slug":     slug,
            "version":  (info.get("version") or {}).get("number") or "?",
            "vulns":    info.get("vulnerabilities") or [],
            "location": info.get("location") or "",
        })

    s["themes"] = []
    for slug, info in (data.get("themes") or {}).items():
        s["themes"].append({
            "slug":    slug,
            "version": (info.get("version") or {}).get("number") or "?",
            "vulns":   info.get("vulnerabilities") or [],
        })

    users = data.get("users") or {}
    s["users"] = list(users.keys()) if isinstance(users, dict) else []
    s["interesting"] = data.get("interesting_findings") or []
    s["vuln_count"] = (
        len(s["wp_vulns"])
        + sum(len(p["vulns"]) for p in s["plugins"])
        + sum(len(t["vulns"]) for t in s["themes"])
    )
    return s


def _vuln_html(vuln: dict) -> str:
    title  = vuln.get("title", "Unknown")
    refs   = vuln.get("references") or {}
    cves   = refs.get("cve") or []
    wpids  = refs.get("wpvulndb") or []
    cvss   = (vuln.get("cvss") or {}).get("score")
    links  = []
    for cve in cves:
        links.append(f'<a href="https://nvd.nist.gov/vuln/detail/CVE-{cve}" target="_blank">CVE-{cve}</a>')
    for wpid in wpids:
        links.append(f'<a href="https://wpscan.com/vulnerability/{wpid}" target="_blank">WPScan</a>')
    cvss_html = f' &nbsp;<span class="cvss">CVSS {cvss}</span>' if cvss else ""
    link_html = " &nbsp;" + " ".join(links) if links else ""
    return f'<div class="vuln-item">⚠ {title}{cvss_html}{link_html}</div>'


def _html_report(rec: dict) -> str:
    d = rec["json_data"]
    s = _summary(d)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    vuln_color   = "#da3633" if s["vuln_count"] > 0 else "#2ea043"
    wp_badge_cls = "danger" if s["wp_status"] == "insecure" else ("warning" if s["wp_status"] else "secondary")

    def badge(text, cls):
        return f'<span class="badge badge-{cls}">{text}</span>'

    plugin_rows = "".join(
        f"""<tr>
          <td><code>{p["slug"]}</code></td><td>{p["version"]}</td>
          <td>{badge(f'{len(p["vulns"])} vuln(s)', "danger") if p["vulns"] else badge("Clean","success")}</td>
          <td class="vuln-list">{"<br>".join(v.get("title","") for v in p["vulns"][:3])}</td>
        </tr>"""
        for p in s["plugins"]
    )
    theme_rows = "".join(
        f"""<tr>
          <td><code>{t["slug"]}</code></td><td>{t["version"]}</td>
          <td>{badge(f'{len(t["vulns"])} vuln(s)', "danger") if t["vulns"] else badge("Clean","success")}</td>
        </tr>"""
        for t in s["themes"]
    )
    wp_vuln_html = "".join(_vuln_html(v) for v in s["wp_vulns"])
    plugin_vuln_html = "".join(
        f'<div class="comp-label"><code>{p["slug"]}</code></div>'
        + "".join(_vuln_html(v) for v in p["vulns"])
        for p in s["plugins"] if p["vulns"]
    )
    theme_vuln_html = "".join(
        f'<div class="comp-label"><code>{t["slug"]}</code></div>'
        + "".join(_vuln_html(v) for v in t["vulns"])
        for t in s["themes"] if t["vulns"]
    )
    cli_text = "\n".join(rec.get("cli_output", []))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WPScan Report — {rec["target"]}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:"Segoe UI",Arial,sans-serif;background:#0d1117;color:#c9d1d9;padding:2rem}}
h1{{color:#58a6ff;font-size:2rem;margin-bottom:.25rem}}
h2{{color:#79c0ff;font-size:1.2rem;margin:2rem 0 .75rem;border-bottom:1px solid #30363d;padding-bottom:.4rem}}
.meta{{color:#8b949e;font-size:.85rem;margin-bottom:1.5rem}}
.badge{{display:inline-block;padding:.2em .6em;border-radius:3px;font-size:.78rem;font-weight:600}}
.badge-danger{{background:#da3633;color:#fff}}.badge-warning{{background:#9e6a03;color:#fff}}
.badge-success{{background:#2ea043;color:#fff}}.badge-secondary{{background:#30363d;color:#c9d1d9}}
.stat-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:1rem;margin:1rem 0 2rem}}
.stat{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.2rem;text-align:center}}
.stat .val{{font-size:2.2rem;font-weight:700}}
.stat .lbl{{font-size:.75rem;color:#8b949e;text-transform:uppercase;letter-spacing:.05em;margin-top:.3rem}}
table{{width:100%;border-collapse:collapse;background:#161b22;border-radius:8px;overflow:hidden;margin-bottom:1.5rem}}
th{{background:#21262d;color:#8b949e;text-transform:uppercase;font-size:.72rem;letter-spacing:.05em;padding:.7rem 1rem;text-align:left}}
td{{padding:.65rem 1rem;border-top:1px solid #30363d;font-size:.88rem}}
tr:hover td{{background:#1c2128}}
code{{background:#21262d;padding:.1em .4em;border-radius:3px;font-size:.82em}}
.vuln-item{{background:#1a0a0a;border-left:3px solid #da3633;padding:.5rem .8rem;margin:.3rem 0;border-radius:0 4px 4px 0;font-size:.83rem}}
.vuln-item a{{color:#79c0ff;font-size:.75rem;margin-left:.3rem}}
.cvss{{background:#7d3c0030;border:1px solid #da363360;color:#f85149;padding:.1em .4em;border-radius:3px;font-size:.72rem}}
.vuln-list{{font-size:.78rem;color:#f85149}}
.comp-label{{color:#8b949e;font-size:.8rem;margin:.6rem 0 .2rem;font-weight:600}}
pre{{background:#010409;border:1px solid #30363d;border-radius:8px;padding:1rem;font-size:.75rem;overflow-x:auto;white-space:pre-wrap;word-break:break-all;color:#c9d1d9;max-height:500px;overflow-y:auto;font-family:monospace}}
.brand{{font-size:2rem;font-weight:900;color:#58a6ff;letter-spacing:-1px}}
.brand span{{color:#79c0ff}}
.by{{font-size:.75rem;color:#8b949e;margin-top:.2rem}}
.by strong{{color:#c9d1d9}}
</style>
</head>
<body>
<div style="margin-bottom:2rem">
  <div class="brand">WPScan <span>GUI</span></div>
  <div class="by">
    <strong>Készítette Mocsári Richárd</strong> &nbsp;·&nbsp; Made by MRX
  </div>
</div>

<h1>Scan Report</h1>
<div class="meta">
  Target: <strong>{rec["target"]}</strong> &nbsp;|&nbsp;
  Mode: <strong>{rec["mode_label"]}</strong> &nbsp;|&nbsp;
  Started: <strong>{rec["started_at"][:19]}</strong> &nbsp;|&nbsp;
  Generated: <strong>{now}</strong>
</div>

<div class="stat-grid">
  <div class="stat"><div class="val" style="color:{vuln_color}">{s["vuln_count"]}</div><div class="lbl">Vulnerabilities</div></div>
  <div class="stat"><div class="val">{len(s["plugins"])}</div><div class="lbl">Plugins Found</div></div>
  <div class="stat"><div class="val">{len(s["themes"])}</div><div class="lbl">Themes Found</div></div>
  <div class="stat"><div class="val">{len(s["users"])}</div><div class="lbl">Users Found</div></div>
</div>

<h2>WordPress Core</h2>
<table><tr><th>Version</th><th>Status</th><th>Core Vulnerabilities</th></tr>
<tr><td><code>{s["wp_version"]}</code></td>
    <td>{badge(s["wp_status"] or "Unknown", wp_badge_cls)}</td>
    <td>{len(s["wp_vulns"])}</td></tr></table>
{wp_vuln_html}

<h2>Plugins ({len(s["plugins"])})</h2>
{"<table><thead><tr><th>Slug</th><th>Version</th><th>Status</th><th>Vulnerabilities</th></tr></thead><tbody>" + plugin_rows + "</tbody></table>" + plugin_vuln_html if s["plugins"] else "<p style='color:#8b949e;margin-bottom:1rem'>No plugins found.</p>"}

<h2>Themes ({len(s["themes"])})</h2>
{"<table><thead><tr><th>Slug</th><th>Version</th><th>Status</th></tr></thead><tbody>" + theme_rows + "</tbody></table>" + theme_vuln_html if s["themes"] else "<p style='color:#8b949e;margin-bottom:1rem'>No themes found.</p>"}

<h2>Users ({len(s["users"])})</h2>
<p style="margin-bottom:1rem">{", ".join(s["users"]) if s["users"] else "None found."}</p>

<h2>Interesting Findings</h2>
{"".join(f'<div class="vuln-item">{f.get("to_s",f.get("type",""))}</div>' for f in s["interesting"]) or "<p style='color:#8b949e;margin-bottom:1rem'>None.</p>"}

<h2>Raw CLI Output</h2>
<pre>{cli_text}</pre>
</body></html>"""


def _pdf_report(rec: dict) -> bytes:
    d = rec["json_data"]
    s = _summary(d)
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    ST   = getSampleStyleSheet()
    BG   = colors.HexColor("#0d1117")
    CARD = colors.HexColor("#161b22")
    HDR  = colors.HexColor("#21262d")
    BORD = colors.HexColor("#30363d")
    ACC  = colors.HexColor("#58a6ff")
    ACC2 = colors.HexColor("#79c0ff")
    RED  = colors.HexColor("#da3633")
    GRN  = colors.HexColor("#2ea043")
    TXT  = colors.HexColor("#c9d1d9")
    MUT  = colors.HexColor("#8b949e")

    def ps(name, **kw):
        return ParagraphStyle(name, parent=kw.pop("parent", ST["Normal"]), **kw)

    title_s = ps("T", textColor=ACC,  fontSize=20, spaceAfter=2, fontName="Helvetica-Bold")
    by_s    = ps("BY", textColor=MUT, fontSize=8,  spaceAfter=10)
    h2_s    = ps("H2", textColor=ACC2, fontSize=12, spaceAfter=4, spaceBefore=14, fontName="Helvetica-Bold")
    body_s  = ps("B", textColor=TXT,  fontSize=9,  spaceAfter=3)
    meta_s  = ps("M", textColor=MUT,  fontSize=8,  spaceAfter=10)
    code_s  = ps("C", textColor=TXT,  fontSize=7,  fontName="Courier",
                 backColor=colors.HexColor("#010409"), leftIndent=6, spaceAfter=1)
    vuln_s  = ps("V", textColor=RED,  fontSize=8,  leftIndent=12, spaceAfter=2)

    def tbl_style(extra=None):
        base = [
            ("BACKGROUND",    (0,0),(-1,0), HDR),
            ("TEXTCOLOR",     (0,0),(-1,0), MUT),
            ("FONTSIZE",      (0,0),(-1,0), 7),
            ("FONTNAME",      (0,0),(-1,0), "Helvetica-Bold"),
            ("GRID",          (0,0),(-1,-1), 0.4, BORD),
            ("ROWBACKGROUNDS",(0,1),(-1,-1), [CARD, colors.HexColor("#1c2128")]),
            ("TEXTCOLOR",     (0,1),(-1,-1), TXT),
            ("FONTSIZE",      (0,1),(-1,-1), 8),
            ("TOPPADDING",    (0,0),(-1,-1), 5),
            ("BOTTOMPADDING", (0,0),(-1,-1), 5),
            ("LEFTPADDING",   (0,0),(-1,-1), 6),
        ]
        if extra:
            base += extra
        return TableStyle(base)

    story = []
    story.append(Paragraph("WPScan GUI — Scan Report", title_s))
    story.append(Paragraph(
        "Készítette <b>Mocsári Richárd</b>  ·  Made by MRX", by_s))
    story.append(Paragraph(
        f"Target: <b>{rec['target']}</b>  |  Mode: <b>{rec['mode_label']}</b>  |  "
        f"Date: <b>{rec['started_at'][:19]}</b>", meta_s))
    story.append(HRFlowable(width="100%", thickness=0.5, color=BORD, spaceAfter=10))

    story.append(Paragraph("Summary", h2_s))
    vc = s["vuln_count"]
    vc_col = "#da3633" if vc > 0 else "#2ea043"
    stat_data = [
        ["Vulnerabilities", "Plugins", "Themes", "Users"],
        [
            Paragraph(f'<font color="{vc_col}"><b>{vc}</b></font>', body_s),
            Paragraph(f"<b>{len(s['plugins'])}</b>", body_s),
            Paragraph(f"<b>{len(s['themes'])}</b>", body_s),
            Paragraph(f"<b>{len(s['users'])}</b>", body_s),
        ],
    ]
    st = Table(stat_data, colWidths=[4.25*cm]*4)
    st.setStyle(tbl_style([
        ("FONTSIZE",      (0,1),(-1,-1), 16),
        ("ALIGN",         (0,0),(-1,-1), "CENTER"),
        ("VALIGN",        (0,0),(-1,-1), "MIDDLE"),
        ("TOPPADDING",    (0,1),(-1,-1), 10),
        ("BOTTOMPADDING", (0,1),(-1,-1), 10),
    ]))
    story.append(st)
    story.append(Spacer(1, .3*cm))

    story.append(Paragraph("WordPress Core", h2_s))
    wp_c = "#da3633" if s["wp_status"] == "insecure" else "#2ea043"
    story.append(Paragraph(
        f'Version: <b>{s["wp_version"]}</b>   Status: <font color="{wp_c}"><b>{s["wp_status"] or "Unknown"}</b></font>',
        body_s))
    for v in s["wp_vulns"]:
        cves = (v.get("references") or {}).get("cve") or []
        cve_str = "  " + ", ".join(f"CVE-{c}" for c in cves) if cves else ""
        story.append(Paragraph(f'⚠ {v.get("title","")}{cve_str}', vuln_s))
    story.append(Spacer(1, .2*cm))

    story.append(Paragraph(f'Plugins ({len(s["plugins"])})', h2_s))
    if s["plugins"]:
        rows = [["Plugin", "Version", "Vulns"]] + [
            [p["slug"], p["version"], str(len(p["vulns"]))] for p in s["plugins"]]
        t = Table(rows, colWidths=[9*cm, 3.5*cm, 2*cm])
        t.setStyle(tbl_style())
        story.append(t)
        for p in s["plugins"]:
            for v in p["vulns"]:
                cves = (v.get("references") or {}).get("cve") or []
                cve_str = "  " + ", ".join(f"CVE-{c}" for c in cves) if cves else ""
                story.append(Paragraph(f'  [{p["slug"]}] ⚠ {v.get("title","")}{cve_str}', vuln_s))
    else:
        story.append(Paragraph("No plugins found.", meta_s))
    story.append(Spacer(1, .2*cm))

    story.append(Paragraph(f'Themes ({len(s["themes"])})', h2_s))
    if s["themes"]:
        rows = [["Theme", "Version", "Vulns"]] + [
            [t["slug"], t["version"], str(len(t["vulns"]))] for t in s["themes"]]
        tbl = Table(rows, colWidths=[9*cm, 3.5*cm, 2*cm])
        tbl.setStyle(tbl_style())
        story.append(tbl)
    else:
        story.append(Paragraph("No themes found.", meta_s))
    story.append(Spacer(1, .2*cm))

    story.append(Paragraph("Users", h2_s))
    story.append(Paragraph(", ".join(s["users"]) if s["users"] else "None found.", body_s))
    story.append(Spacer(1, .2*cm))

    if s["interesting"]:
        story.append(Paragraph("Interesting Findings", h2_s))
        for f in s["interesting"]:
            story.append(Paragraph(f'• {f.get("to_s", f.get("type",""))}', body_s))
        story.append(Spacer(1, .2*cm))

    story.append(Paragraph("Raw CLI Output", h2_s))
    for line in rec.get("cli_output", [])[:150]:
        if line.strip():
            safe = line.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            story.append(Paragraph(safe[:200], code_s))

    doc.build(story)
    return buf.getvalue()


# ── WP Extra Tools ─────────────────────────────────────────────────────────────

_wp_jobs      = {}   # job_id -> {stop_event, status, target, results}
_exploit_jobs = {}   # job_id -> {stop_event, target, results}


def _wp_emit(job_id):
    """Return an emit helper bound to this job's socket events."""
    def _emit(kind, payload):
        if kind == "line":
            socketio.emit("wp_line", {"id": job_id, "line": payload})
        elif kind == "result":
            socketio.emit("wp_result", {"id": job_id, **payload})
            _wp_jobs[job_id].setdefault("results", []).append(payload)
    return _emit


def _wp_run_tool(job_id, tool_key, target, opts, emit_done=True):
    rec   = _wp_jobs[job_id]
    emit  = _wp_emit(job_id)
    fn    = wp_tools.TOOLS[tool_key]
    label = wp_tools.TOOL_LABELS[tool_key]

    socketio.emit("wp_status", {"id": job_id, "tool": tool_key,
                                "label": label, "status": "running"})
    emit("line", f"\n{'─'*60}")
    emit("line", f"[*] {label}")
    emit("line", f"{'─'*60}")

    try:
        fn(target, rec["stop_event"], emit, opts)
    except Exception as exc:
        emit("line", f"[!] Error in {label}: {exc}")

    if emit_done and not rec["stop_event"].is_set():
        socketio.emit("wp_status", {"id": job_id, "tool": tool_key,
                                    "label": label, "status": "done"})


def _wp_run_all(job_id, tools, target, opts):
    rec = _wp_jobs[job_id]
    for tool_key in tools:
        if rec["stop_event"].is_set():
            break
        _wp_run_tool(job_id, tool_key, target, opts, emit_done=False)

    final = "stopped" if rec["stop_event"].is_set() else "done"
    socketio.emit("wp_status", {"id": job_id, "tool": "all",
                                "label": "All tools", "status": final})
    socketio.emit("wp_line", {"id": job_id, "line": "\n[✓] WP Tools scan complete"})


def _parse_targets(data):
    """Extract and normalise target list from request data."""
    raw = data.get("targets") or []
    if not raw:
        t = (data.get("target") or "").strip()
        if t: raw = [t]
    result = []
    for t in raw:
        t = t.strip()
        if not t: continue
        if not t.startswith(("http://", "https://")):
            t = "https://" + t
        result.append(t)
    return result


def _wp_run_all_targets(job_id, tools, targets, opts):
    rec = _wp_jobs[job_id]
    emit = _wp_emit(job_id)
    for i, target in enumerate(targets):
        if rec["stop_event"].is_set():
            break
        if len(targets) > 1:
            emit("line", "")
            emit("line", "═" * 58)
            emit("line", f"  TARGET {i+1}/{len(targets)}: {target}")
            emit("line", "═" * 58)
        _wp_run_all(job_id, tools, target, opts)


def _wp_run_one_targets(job_id, tool_key, targets, opts):
    rec = _wp_jobs[job_id]
    for i, target in enumerate(targets):
        if rec["stop_event"].is_set():
            break
        if len(targets) > 1:
            emit = _wp_emit(job_id)
            emit("line", "")
            emit("line", "═" * 58)
            emit("line", f"  TARGET {i+1}/{len(targets)}: {target}")
            emit("line", "═" * 58)
        _wp_run_tool(job_id, tool_key, target, opts, emit_done=(i == len(targets) - 1))


@app.route("/api/wp/run", methods=["POST"])
def wp_run():
    data    = request.get_json(force=True) or {}
    targets = _parse_targets(data)
    tools   = data.get("tools") or list(wp_tools.TOOLS.keys())
    opts    = data.get("opts") or {}

    if not targets:
        return jsonify({"error": "Target required"}), 400
    invalid = [t for t in tools if t not in wp_tools.TOOLS]
    if invalid:
        return jsonify({"error": f"Unknown tool(s): {invalid}"}), 400

    job_id = uuid.uuid4().hex[:8]
    _wp_jobs[job_id] = {"stop_event": threading.Event(), "status": "running",
                        "target": targets[0], "results": []}

    threading.Thread(
        target=_wp_run_all_targets,
        args=(job_id, tools, targets, opts),
        daemon=True,
    ).start()

    return jsonify({"id": job_id, "targets": targets, "target": targets[0], "tools": tools})


@app.route("/api/wp/run/<tool_key>", methods=["POST"])
def wp_run_one(tool_key):
    if tool_key not in wp_tools.TOOLS:
        return jsonify({"error": "Unknown tool"}), 404

    data    = request.get_json(force=True) or {}
    targets = _parse_targets(data)
    opts    = data.get("opts") or {}

    if not targets:
        return jsonify({"error": "Target required"}), 400

    job_id = uuid.uuid4().hex[:8]
    _wp_jobs[job_id] = {"stop_event": threading.Event(), "status": "running",
                        "target": targets[0], "results": []}

    threading.Thread(
        target=_wp_run_one_targets,
        args=(job_id, tool_key, targets, opts),
        daemon=True,
    ).start()

    return jsonify({"id": job_id, "targets": targets, "target": targets[0], "tool": tool_key})


@app.route("/api/wp/stop/<job_id>", methods=["POST"])
def wp_stop(job_id):
    rec = _wp_jobs.get(job_id)
    if not rec:
        return jsonify({"error": "Not found"}), 404
    rec["stop_event"].set()
    return jsonify({"ok": True})


@app.route("/api/wpscan/quota", methods=["GET"])
def wpscan_quota():
    import requests as _req
    token = request.args.get("token", "").strip()
    if not token:
        return jsonify({"error": "No token"}), 400
    try:
        r = _req.get(
            "https://wpscan.com/api/v3/status",
            headers={"Authorization": f"Token token={token}"},
            timeout=8,
        )
        return jsonify(r.json()), r.status_code
    except Exception as exc:
        return jsonify({"error": str(exc)}), 502


@app.route("/api/wp/report/<job_id>/pdf", methods=["GET"])
def wp_report_pdf(job_id):
    rec = _wp_jobs.get(job_id)
    if not rec:
        return jsonify({"error": "Job not found or expired"}), 404
    pdf_bytes = _wp_pdf_report(rec.get("target", "—"), rec.get("results", []))
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"wp-tools-{job_id}.pdf",
    )


def _wp_pdf_report(target: str, results: list) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    ST   = getSampleStyleSheet()
    BG   = colors.HexColor("#0d1117")  # noqa: F841
    CARD = colors.HexColor("#161b22")
    HDR  = colors.HexColor("#21262d")
    BORD = colors.HexColor("#30363d")
    ACC  = colors.HexColor("#58a6ff")
    ACC2 = colors.HexColor("#79c0ff")
    RED  = colors.HexColor("#da3633")
    GRN  = colors.HexColor("#3fb950")
    YEL  = colors.HexColor("#d29922")
    TXT  = colors.HexColor("#c9d1d9")
    MUT  = colors.HexColor("#8b949e")

    def ps(name, **kw):
        return ParagraphStyle(name, parent=kw.pop("parent", ST["Normal"]), **kw)

    title_s = ps("T",  textColor=ACC,  fontSize=18, spaceAfter=2, fontName="Helvetica-Bold")
    by_s    = ps("BY", textColor=MUT,  fontSize=8,  spaceAfter=8)
    h2_s    = ps("H2", textColor=ACC2, fontSize=11, spaceAfter=4, spaceBefore=12, fontName="Helvetica-Bold")
    body_s  = ps("B",  textColor=TXT,  fontSize=9,  spaceAfter=3)
    meta_s  = ps("M",  textColor=MUT,  fontSize=8,  spaceAfter=8)
    ok_s    = ps("OK", textColor=GRN,  fontSize=9,  spaceAfter=3)
    fail_s  = ps("FL", textColor=RED,  fontSize=9,  spaceAfter=3, leftIndent=8)
    warn_s  = ps("WN", textColor=YEL,  fontSize=9,  spaceAfter=3, leftIndent=8)
    code_s  = ps("C",  textColor=TXT,  fontSize=7,  fontName="Courier", spaceAfter=2, leftIndent=6)

    def tbl_style(extra=None):
        base = [
            ("BACKGROUND",    (0, 0), (-1, 0), HDR),
            ("TEXTCOLOR",     (0, 0), (-1, 0), MUT),
            ("FONTSIZE",      (0, 0), (-1, 0), 7),
            ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID",          (0, 0), (-1, -1), 0.4, BORD),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CARD, colors.HexColor("#1c2128")]),
            ("TEXTCOLOR",     (0, 1), (-1, -1), TXT),
            ("FONTSIZE",      (0, 1), (-1, -1), 8),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ]
        if extra:
            base += extra
        return TableStyle(base)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    story = []
    story.append(Paragraph("WPScan GUI — WP Tools Report", title_s))
    story.append(Paragraph("Készítette <b>Mocsári Richárd</b>  ·  Made by MRX", by_s))
    story.append(Paragraph(f"Target: <b>{target}</b>  |  Generated: <b>{now}</b>", meta_s))
    story.append(HRFlowable(width="100%", thickness=0.5, color=BORD, spaceAfter=10))

    _SEV_COLOR = {"CRITICAL": "#f85149", "HIGH": "#ff7b72",
                  "MEDIUM": "#d29922", "LOW": "#3fb950", "INFO": "#8b949e"}

    for res in results:
        rtype = res.get("type", "")

        if rtype == "rest_users":
            story.append(Paragraph("REST API User Enumeration", h2_s))
            users = res.get("users", [])
            if not users:
                story.append(Paragraph("✓ No users exposed via REST API or author enumeration.", ok_s))
            else:
                story.append(Paragraph(f"⚠ {len(users)} user(s) found:", fail_s))
                rows = [["ID", "Login (slug)", "Display Name"]] + [
                    [str(u.get("id", "")), u.get("slug", ""), u.get("name", "")] for u in users
                ]
                t = Table(rows, colWidths=[2*cm, 7*cm, 6.5*cm])
                t.setStyle(tbl_style())
                story.append(t)

        elif rtype == "xmlrpc":
            story.append(Paragraph("XML-RPC Test", h2_s))
            if res.get("enabled"):
                story.append(Paragraph(
                    f"⚠ XML-RPC ENABLED — {res.get('method_count', 0)} methods available", fail_s))
                danger = res.get("dangerous", [])
                if danger:
                    story.append(Paragraph(
                        "Dangerous methods: " + ", ".join(danger), fail_s))
            else:
                msg = "XML-RPC blocked (403/405)" if res.get("blocked") else "XML-RPC disabled / not found"
                story.append(Paragraph(f"✓ {msg}", ok_s))

        elif rtype in ("hardening", "headers"):
            label = "Hardening Audit" if rtype == "hardening" else "Security Headers"
            story.append(Paragraph(label, h2_s))
            score = res.get("score", 0)
            grade = res.get("grade", "?")
            sc = "#3fb950" if score >= 80 else "#d29922" if score >= 60 else "#da3633"
            story.append(Paragraph(
                f'Score: <font color="{sc}"><b>{score}/100  Grade {grade}</b></font>', body_s))
            for chk in res.get("checks", []):
                name = chk.get("name") or chk.get("desc", "")
                sev  = chk.get("severity", "")
                sc_c = _SEV_COLOR.get(sev, "#8b949e")
                if chk["status"] == "PASS":
                    story.append(Paragraph(f'✓ {name}', ok_s))
                elif chk["status"] == "WARN":
                    story.append(Paragraph(
                        f'<font color="{sc_c}">⚠ {name}</font>', warn_s))
                else:
                    story.append(Paragraph(
                        f'<font color="{sc_c}">✗ [{sev}] {name}</font>', fail_s))

        elif rtype == "backup":
            story.append(Paragraph("Backup / Sensitive File Scan", h2_s))
            found = res.get("found", [])
            if not found:
                story.append(Paragraph(
                    f"✓ No exposed files (checked {res.get('checked', 0)} patterns)", ok_s))
            else:
                story.append(Paragraph(f"⚠ {len(found)} exposed file(s):", fail_s))
                rows = [["Path", "HTTP", "Size", "Content-Type"]] + [
                    [f["path"], str(f["status"]), str(f.get("size", "?")), f.get("content_type", "?")]
                    for f in found
                ]
                t = Table(rows, colWidths=[8*cm, 1.5*cm, 2*cm, 4*cm])
                t.setStyle(tbl_style())
                story.append(t)

        elif rtype == "recon":
            story.append(Paragraph("Sitemap / Robots / Path Recon", h2_s))
            items = res.get("discovered", [])
            if not items:
                story.append(Paragraph("Nothing discovered.", meta_s))
            else:
                rows = [["Source", "Type", "URL / Path"]] + [
                    [i.get("source", ""), i.get("type", ""), i.get("url", "")[:80]]
                    for i in items[:60]
                ]
                t = Table(rows, colWidths=[3*cm, 2*cm, 10.5*cm])
                t.setStyle(tbl_style())
                story.append(t)
                if len(items) > 60:
                    story.append(Paragraph(f"… and {len(items) - 60} more", meta_s))

        elif rtype == "login_finder":
            story.append(Paragraph("Login Page Finder", h2_s))
            found = res.get("found", [])
            login_pages = [f for f in found if f.get("is_login")]
            if not login_pages:
                story.append(Paragraph(
                    f"✓ No confirmed login pages found (checked {res.get('checked', 0)} paths)", ok_s))
            else:
                story.append(Paragraph(f"⚠ {len(login_pages)} login page(s) found:", fail_s))
                for f in login_pages:
                    story.append(Paragraph(
                        f'  • {f["path"]}  [{f["status"]}]  →  {f.get("url", "")}', code_s))

        story.append(Spacer(1, .15*cm))

    doc.build(story)
    return buf.getvalue()


@app.route("/api/exploit/run", methods=["POST"])
def api_exploit_run():
    data    = request.get_json(force=True) or {}
    scan_id = (data.get("scan_id") or "").strip()
    opts    = data.get("opts") or {}

    # Accept targets list or single target (backwards compat)
    raw = data.get("targets") or []
    if not raw:
        t = (data.get("target") or "").strip()
        if t: raw = [t]
    targets = []
    for t in raw:
        t = t.strip()
        if not t: continue
        if not t.startswith(("http://", "https://")):
            t = "https://" + t
        targets.append(t)

    if not targets:
        return jsonify({"error": "At least one target required"}), 400

    wpscan_json = None
    if scan_id and scan_id in _scans:
        wpscan_json = _scans[scan_id].get("json_data")

    job_id = uuid.uuid4().hex[:8]
    _exploit_jobs[job_id] = {
        "stop_event": threading.Event(),
        "targets":    targets,
        "target":     targets[0],
        "results":    [],
    }

    current = {"url": targets[0]}

    def _emit(kind, payload):
        if kind == "line":
            socketio.emit("exploit_line", {"id": job_id, "line": payload})
        elif kind == "result":
            full = {**payload, "target": current["url"]}
            socketio.emit("exploit_result", {"id": job_id, **full})
            _exploit_jobs[job_id]["results"].append(full)

    def _run():
        try:
            for i, tgt in enumerate(targets):
                if _exploit_jobs[job_id]["stop_event"].is_set():
                    break
                current["url"] = tgt
                if len(targets) > 1:
                    _emit("line", "")
                    _emit("line", "═" * 58)
                    _emit("line", f"  TARGET {i+1}/{len(targets)}: {tgt}")
                    _emit("line", "═" * 58)
                exploit_engine.run_exploit_engine(
                    tgt, wpscan_json,
                    _exploit_jobs[job_id]["stop_event"],
                    _emit, opts)
            status = "stopped" if _exploit_jobs[job_id]["stop_event"].is_set() else "done"
        except Exception as exc:
            _emit("line", f"[!] Engine error: {exc}")
            status = "error"
        socketio.emit("exploit_status", {"id": job_id, "status": status})

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"id": job_id, "targets": targets, "target": targets[0]})


@app.route("/api/exploit/<job_id>/stop", methods=["POST"])
def api_exploit_stop(job_id):
    rec = _exploit_jobs.get(job_id)
    if not rec:
        return jsonify({"error": "Not found"}), 404
    rec["stop_event"].set()
    return jsonify({"ok": True})


@app.route("/api/exploit/<job_id>/pdf", methods=["GET"])
def api_exploit_pdf(job_id):
    rec = _exploit_jobs.get(job_id)
    if not rec:
        return jsonify({"error": "Job not found or expired"}), 404
    pdf_bytes = _exploit_pdf_report(rec["target"], rec["results"])
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"exploit-report-{job_id}.pdf",
    )


@app.route("/api/exploit/<job_id>/html", methods=["GET"])
def api_exploit_html(job_id):
    rec = _exploit_jobs.get(job_id)
    if not rec:
        return jsonify({"error": "Job not found or expired"}), 404
    html_str = _exploit_html_report(rec["target"], rec["results"])
    return send_file(
        BytesIO(html_str.encode("utf-8")),
        mimetype="text/html",
        as_attachment=True,
        download_name=f"exploit-report-{job_id}.html",
    )


def _exploit_html_report(target: str, results: list) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    exploit_results = [r for r in results if r.get("type") == "exploit_result"]
    confirmed  = [r for r in exploit_results if r["status"] == "CONFIRMED"]
    potential  = [r for r in exploit_results if r["status"] == "POTENTIAL"]
    not_expl   = [r for r in exploit_results if r["status"] == "NOT_EXPLOITABLE"]

    def _esc(s):
        return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

    SEV_COLOR = {
        "CRITICAL": "#f85149", "HIGH": "#ff7b72",
        "MEDIUM": "#d29922",   "LOW": "#3fb950", "INFO": "#8b949e",
    }
    STATUS_COLOR = {
        "CONFIRMED": "#da3633", "POTENTIAL": "#d29922",
        "NOT_EXPLOITABLE": "#3fb950", "ERROR": "#8b949e",
    }
    STATUS_LABEL = {
        "CONFIRMED": "CONFIRMED", "POTENTIAL": "POTENTIAL",
        "NOT_EXPLOITABLE": "NOT EXPLOITABLE", "ERROR": "ERROR",
    }

    def _card(res):
        st     = res.get("status", "")
        sc     = STATUS_COLOR.get(st, "#8b949e")
        sev    = res.get("severity", "")
        sevc   = SEV_COLOR.get(sev, "#8b949e")
        cve    = _esc(res.get("cve", ""))
        plugin = _esc(res.get("plugin", ""))
        title  = _esc(res.get("title", ""))
        ev     = _esc(res.get("evidence", ""))
        hint   = _esc(res.get("hint", "")).replace("&#10;", "\n").replace("\n", "<br>")
        fix    = _esc(res.get("fix", ""))
        nvd    = f'<a href="https://nvd.nist.gov/vuln/detail/{cve}" target="_blank" style="color:#58a6ff;text-decoration:none;">{cve}</a>' if cve else ""
        return f"""
    <div class="card" style="border-left:4px solid {sc};">
      <div class="card-header">
        <span class="status-badge" style="background:{sc};">{STATUS_LABEL.get(st, st)}</span>
        <span class="title">{title}</span>
        <div class="badges">
          {f'<span class="badge-cve">{nvd}</span>' if cve else ''}
          {f'<span class="badge-plugin">{plugin}</span>' if plugin else ''}
          {f'<span class="badge-sev" style="color:{sevc};border-color:{sevc};">{sev}</span>' if sev else ''}
        </div>
      </div>
      {f'<div class="evidence"><pre>{ev}</pre></div>' if ev else ''}
      {f'<div class="hint"><span class="label">Request:</span><br><code>{hint}</code></div>' if hint else ''}
      {f'<div class="fix"><span class="label">Fix:</span> {fix}</div>' if fix else ''}
    </div>"""

    def _group(heading, icon, color, group):
        if not group:
            return ""
        cards = "\n".join(_card(r) for r in group)
        return f"""
  <section>
    <h2 style="color:{color};">{icon} {_esc(heading)} <span class="count">({len(group)})</span></h2>
    {cards}
  </section>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exploit Report — {_esc(target)}</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; }}
  body {{ background:#0d1117; color:#c9d1d9; font-family:'Segoe UI',system-ui,sans-serif; margin:0; padding:24px; }}
  h1 {{ color:#58a6ff; font-size:1.6rem; margin-bottom:4px; }}
  .meta {{ color:#8b949e; font-size:.85rem; margin-bottom:24px; }}
  .meta b {{ color:#c9d1d9; }}
  hr {{ border:none; border-top:1px solid #30363d; margin:20px 0; }}
  .summary-bar {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:28px; }}
  .sb-item {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:14px 20px; text-align:center; min-width:110px; flex:1; }}
  .sb-item .num {{ font-size:2rem; font-weight:700; }}
  .sb-item .lbl {{ font-size:.75rem; color:#8b949e; margin-top:4px; }}
  .sb-item.confirmed .num {{ color:#f85149; }}
  .sb-item.potential  .num {{ color:#d29922; }}
  .sb-item.clean      .num {{ color:#3fb950; }}
  .sb-item.total      .num {{ color:#58a6ff; }}
  section {{ margin-bottom:32px; }}
  h2 {{ font-size:1.05rem; margin:0 0 12px; }}
  h2 .count {{ color:#8b949e; font-weight:400; font-size:.9em; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; margin-bottom:12px; overflow:hidden; }}
  .card-header {{ padding:12px 16px; display:flex; flex-wrap:wrap; align-items:center; gap:8px; background:#1c2128; }}
  .status-badge {{ font-size:.7rem; font-weight:700; padding:3px 8px; border-radius:20px; color:#fff; letter-spacing:.04em; }}
  .title {{ font-weight:600; color:#e6edf3; flex:1; min-width:140px; }}
  .badges {{ display:flex; gap:6px; flex-wrap:wrap; margin-left:auto; }}
  .badge-cve {{ font-size:.75rem; background:#0d419d22; border:1px solid #1f6feb; color:#58a6ff; padding:2px 8px; border-radius:4px; }}
  .badge-plugin {{ font-size:.75rem; background:#21262d; color:#8b949e; padding:2px 8px; border-radius:4px; border:1px solid #30363d; }}
  .badge-sev {{ font-size:.75rem; background:transparent; padding:2px 8px; border-radius:4px; border:1px solid; font-weight:600; }}
  .evidence {{ padding:10px 16px; }}
  .evidence pre {{ background:#0d1117; border:1px solid #30363d; border-radius:6px; padding:10px; font-size:.78rem; overflow-x:auto; white-space:pre-wrap; word-break:break-all; margin:0; color:#c9d1d9; }}
  .hint {{ padding:6px 16px 4px; font-size:.8rem; }}
  .fix  {{ padding:4px 16px 12px; font-size:.8rem; color:#8b949e; }}
  .label {{ color:#8b949e; font-size:.75rem; text-transform:uppercase; letter-spacing:.05em; }}
  code {{ background:#0d1117; border-radius:4px; padding:4px 6px; font-size:.78rem; color:#c9d1d9; word-break:break-all; }}
  footer {{ margin-top:40px; border-top:1px solid #21262d; padding-top:12px; color:#8b949e; font-size:.8rem; }}
  @media print {{ body {{ background:#fff; color:#000; }} .card {{ border-color:#ccc; }} }}
</style>
</head>
<body>
<h1>WPScan GUI — Exploit Engine Report</h1>
<p class="meta">
  <b>Target:</b> {_esc(target)} &nbsp;|&nbsp;
  <b>Generated:</b> {now} &nbsp;|&nbsp;
  <b>Author:</b> Mocsári Richárd · MRX
</p>
<hr>

<div class="summary-bar">
  <div class="sb-item confirmed"><div class="num">{len(confirmed)}</div><div class="lbl">Confirmed</div></div>
  <div class="sb-item potential"><div class="num">{len(potential)}</div><div class="lbl">Potential</div></div>
  <div class="sb-item clean"><div class="num">{len(not_expl)}</div><div class="lbl">Not Exploitable</div></div>
  <div class="sb-item total"><div class="num">{len(exploit_results)}</div><div class="lbl">Total Tested</div></div>
</div>

{_group("Confirmed Exploitable", "✗", "#f85149", confirmed)}
{_group("Potential / Partial", "⚠", "#d29922", potential)}
{_group("Not Exploitable", "✓", "#3fb950", not_expl)}

<footer>
  Generated by <b>WPScan GUI</b> · For authorized penetration testing only ·
  CVE links: <a href="https://nvd.nist.gov/" style="color:#58a6ff;">NVD / NIST</a>
</footer>
</body>
</html>"""
    return html


def _exploit_pdf_report(target: str, results: list) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    ST   = getSampleStyleSheet()
    CARD = colors.HexColor("#161b22")
    HDR  = colors.HexColor("#21262d")
    BORD = colors.HexColor("#30363d")
    ACC  = colors.HexColor("#58a6ff")
    ACC2 = colors.HexColor("#79c0ff")
    RED  = colors.HexColor("#da3633")
    YEL  = colors.HexColor("#d29922")
    GRN  = colors.HexColor("#3fb950")
    TXT  = colors.HexColor("#c9d1d9")
    MUT  = colors.HexColor("#8b949e")

    def ps(name, **kw):
        return ParagraphStyle(name, parent=kw.pop("parent", ST["Normal"]), **kw)

    title_s  = ps("T",   textColor=ACC,  fontSize=18, spaceAfter=2, fontName="Helvetica-Bold")
    by_s     = ps("BY",  textColor=MUT,  fontSize=8,  spaceAfter=8)
    h2_s     = ps("H2",  textColor=ACC2, fontSize=11, spaceAfter=4, spaceBefore=12, fontName="Helvetica-Bold")
    meta_s   = ps("M",   textColor=MUT,  fontSize=8,  spaceAfter=8)
    body_s   = ps("B",   textColor=TXT,  fontSize=9,  spaceAfter=3)
    ok_s     = ps("OK",  textColor=GRN,  fontSize=9,  spaceAfter=3)
    fail_s   = ps("FL",  textColor=RED,  fontSize=9,  spaceAfter=3, leftIndent=8)
    pot_s    = ps("PT",  textColor=YEL,  fontSize=9,  spaceAfter=3, leftIndent=8)
    code_s   = ps("C",   textColor=TXT,  fontSize=7,  fontName="Courier", spaceAfter=2, leftIndent=8)
    evid_s   = ps("EV",  textColor=MUT,  fontSize=7,  fontName="Courier", spaceAfter=4, leftIndent=12)

    def tbl_style(extra=None):
        base = [
            ("BACKGROUND",     (0, 0), (-1, 0), HDR),
            ("TEXTCOLOR",      (0, 0), (-1, 0), MUT),
            ("FONTSIZE",       (0, 0), (-1, 0), 7),
            ("FONTNAME",       (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID",           (0, 0), (-1, -1), 0.4, BORD),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CARD, colors.HexColor("#1c2128")]),
            ("TEXTCOLOR",      (0, 1), (-1, -1), TXT),
            ("FONTSIZE",       (0, 1), (-1, -1), 8),
            ("TOPPADDING",     (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",  (0, 0), (-1, -1), 5),
            ("LEFTPADDING",    (0, 0), (-1, -1), 6),
        ]
        if extra:
            base += extra
        return TableStyle(base)

    _SEV_COL = {"CRITICAL": "#f85149", "HIGH": "#ff7b72",
                "MEDIUM": "#d29922",   "LOW": "#3fb950", "INFO": "#8b949e"}

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    exploit_results = [r for r in results if r.get("type") == "exploit_result"]
    summary_rec     = next((r for r in results if r.get("type") == "exploit_summary"), {})

    confirmed  = [r for r in exploit_results if r["status"] == "CONFIRMED"]
    potential  = [r for r in exploit_results if r["status"] == "POTENTIAL"]
    not_expl   = [r for r in exploit_results if r["status"] == "NOT_EXPLOITABLE"]

    story = []
    story.append(Paragraph("WPScan GUI — Exploit Engine Report", title_s))
    story.append(Paragraph("Készítette <b>Mocsári Richárd</b>  ·  Made by MRX", by_s))
    story.append(Paragraph(
        f"Target: <b>{target}</b>  |  Generated: <b>{now}</b>", meta_s))
    story.append(HRFlowable(width="100%", thickness=0.5,
                            color=BORD, spaceAfter=10))

    # Summary table
    story.append(Paragraph("Executive Summary", h2_s))
    rc = "#da3633" if confirmed else "#3fb950"
    stat_data = [
        ["Confirmed", "Potential", "Not Exploitable", "Total"],
        [
            Paragraph(f'<font color="{rc}"><b>{len(confirmed)}</b></font>', body_s),
            Paragraph(f'<font color="#d29922"><b>{len(potential)}</b></font>', body_s),
            Paragraph(f"<b>{len(not_expl)}</b>", body_s),
            Paragraph(f"<b>{len(exploit_results)}</b>", body_s),
        ],
    ]
    st = Table(stat_data, colWidths=[4.25*cm]*4)
    st.setStyle(tbl_style([
        ("FONTSIZE",      (0, 1), (-1, -1), 16),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 1), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 10),
    ]))
    story.append(st)
    story.append(Spacer(1, .4*cm))

    def _render_group(title, group, st_obj, icon=""):
        if not group:
            return
        story.append(Paragraph(f"{icon} {title} ({len(group)})", h2_s))
        for res in group:
            sev  = res.get("severity", "")
            sc   = _SEV_COL.get(sev, "#8b949e")
            cve  = f"  [{res['cve']}]" if res.get("cve") else ""
            plug = f"  ({res['plugin']})" if res.get("plugin") else ""
            story.append(Paragraph(
                f'<font color="{sc}">■</font>  <b>{res["title"]}</b>{cve}{plug}',
                st_obj))
            if res.get("evidence"):
                safe = (res["evidence"]
                        .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
                for ln in safe.splitlines()[:6]:
                    story.append(Paragraph(ln[:120], evid_s))
            if res.get("hint"):
                story.append(Paragraph(
                    f'Request: {res["hint"].replace(chr(10), "  |  ")}', code_s))
            if res.get("fix"):
                story.append(Paragraph(f'Fix: {res["fix"]}', code_s))
            story.append(Spacer(1, .15*cm))

    _render_group("Confirmed Exploitable", confirmed, fail_s, "✗")
    _render_group("Potential / Partial",   potential, pot_s,  "⚠")
    _render_group("Not Exploitable",       not_expl,  ok_s,   "✓")

    doc.build(story)
    return buf.getvalue()


def _free_port(start: int = 5100) -> int:
    import socket as _s
    for port in range(start, start + 500):
        with _s.socket(_s.AF_INET, _s.SOCK_STREAM) as sock:
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise RuntimeError("No free port found in range")


if __name__ == "__main__":
    port = _free_port()
    print(f"[*] WPScan GUI →  http://0.0.0.0:{port}")
    socketio.run(app, host="0.0.0.0", port=port, debug=False, allow_unsafe_werkzeug=True)
