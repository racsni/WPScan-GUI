from gevent import monkey
monkey.patch_all()
from gevent import sleep as _gsleep

from flask import Flask, render_template, request, jsonify, send_file
from flask_socketio import SocketIO
import wp_tools
import exploit_engine
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, PageBreak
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
socketio = SocketIO(app, async_mode="gevent", cors_allowed_origins="*")

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

_scans    = {}
_bf_scans = {}
_auto_jobs = {}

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

def _wrap_cmd(cmd):
    """Wrap with unbuffer (pty) so Ruby flushes output line-by-line."""
    import shutil
    if shutil.which("unbuffer"):
        return ["unbuffer"] + cmd
    return cmd


def _run(scan_id, target, mode, api_token, opts):
    rec = _scans[scan_id]
    base_flags = SCAN_MODES[mode]["flags"] + _build_extra_flags(opts)

    cmd = ["wpscan", "--url", target, "--no-update", "--format", "cli-no-colour"] + base_flags
    if api_token:
        cmd += ["--api-token", api_token]

    socketio.emit("scan_line", {"id": scan_id, "line": f"[*] Command: {' '.join(cmd)}"})

    try:
        proc = subprocess.Popen(_wrap_cmd(cmd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        rec["process"] = proc
        rec["status"] = "running"
        socketio.emit("scan_status", {"id": scan_id, "status": "running"})

        while True:
            raw = proc.stdout.readline()
            if not raw:
                break
            if rec["stop_event"].is_set():
                proc.terminate()
                break
            line = _strip(raw.rstrip("\r\n"))
            rec["cli_output"].append(line)
            socketio.emit("scan_line", {"id": scan_id, "line": line})
            if rec.get("auto_mirror"):
                socketio.emit("auto_line", {"id": rec["auto_mirror"], "line": line})
            _emit_progress(scan_id, line)
            _gsleep(0)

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
        jp = subprocess.run(_wrap_cmd(json_cmd), capture_output=True, text=True,
                            timeout=600)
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
        "users":         len(s["users"]),
        "wp_version":    s["wp_version"],
        "wp_status":     s["wp_status"],
        "total_vulns":   s["vuln_count"],
        "plugin_count":  len(s["plugins"]),
        "theme_count":   len(s["themes"]),
        "interesting_count": len(s["interesting"]),
    })

    socketio.emit("scan_status", {"id": scan_id, "status": "done",
                                  "completed_at": rec["completed_at"]})
    socketio.emit("scan_line", {"id": scan_id, "line": "\n[✓] Reports ready — JSON / HTML / PDF"})


def _save_txt(rec):
    with open(os.path.join(REPORTS_DIR, f"{rec['id']}.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(rec["cli_output"]))


def _save_wp_job(job_id):
    rec = _wp_jobs.get(job_id)
    if not rec:
        return
    data = {k: v for k, v in rec.items() if k not in ("stop_event", "auto_mirror")}
    path = os.path.join(REPORTS_DIR, f"wp_{job_id}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _save_exploit_job(job_id):
    rec = _exploit_jobs.get(job_id)
    if not rec:
        return
    data = {k: v for k, v in rec.items() if k not in ("stop_event",)}
    path = os.path.join(REPORTS_DIR, f"exploit_{job_id}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _save_bf_job(job_id):
    rec = _bf_scans.get(job_id)
    if not rec:
        return
    data = {k: v for k, v in rec.items() if k not in ("stop_event", "process")}
    path = os.path.join(REPORTS_DIR, f"bf_{job_id}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _load_persisted_jobs():
    """Load WP Tools / Exploit / BruteForce jobs from disk on startup."""
    import glob
    for path in glob.glob(os.path.join(REPORTS_DIR, "wp_*.json")):
        try:
            with open(path, encoding="utf-8") as f:
                rec = json.load(f)
            jid = rec.get("id")
            if jid and jid not in _wp_jobs:
                rec["stop_event"] = threading.Event()
                _wp_jobs[jid] = rec
        except Exception:
            pass
    for path in glob.glob(os.path.join(REPORTS_DIR, "exploit_*.json")):
        try:
            with open(path, encoding="utf-8") as f:
                rec = json.load(f)
            jid = rec.get("id")
            if jid and jid not in _exploit_jobs:
                rec["stop_event"] = threading.Event()
                _exploit_jobs[jid] = rec
        except Exception:
            pass
    for path in glob.glob(os.path.join(REPORTS_DIR, "bf_*.json")):
        try:
            with open(path, encoding="utf-8") as f:
                rec = json.load(f)
            jid = rec.get("id")
            if jid and jid not in _bf_scans:
                rec["stop_event"] = threading.Event()
                rec["process"] = None
                _bf_scans[jid] = rec
        except Exception:
            pass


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

_BF_CRED_RE = re.compile(
    r"\[SUCCESS\].*?[Uu]sername[:\s]+(.+?)[,\s]+[Pp]assword[:\s]+(.+)|"
    r"\|\s*Username:\s*(.+?),\s*Password:\s*(.+)",
    re.IGNORECASE
)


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
    socketio.emit("bf_line", {"id": bf_id, "line": f"[*] Command: {' '.join(cmd)}"})
    try:
        proc = subprocess.Popen(_wrap_cmd(cmd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        rec["process"] = proc
        while True:
            raw = proc.stdout.readline()
            if not raw:
                break
            if rec["stop_event"].is_set():
                proc.terminate()
                break
            line = _strip(raw.rstrip("\r\n"))
            rec["cli_output"].append(line)
            socketio.emit("bf_line", {"id": bf_id, "line": line})
            if rec.get("auto_mirror"):
                socketio.emit("auto_line", {"id": rec["auto_mirror"], "line": line})
            _gsleep(0)
            m = _BF_CRED_RE.search(line)
            if m:
                user = (m.group(1) or m.group(3) or "").strip()
                pwd  = (m.group(2) or m.group(4) or "").strip()
                if user and pwd:
                    rec["credentials_found"].append({"username": user, "password": pwd})
        proc.wait()
        rec["status"] = "done"
        rec["completed_at"] = datetime.now().isoformat()
        socketio.emit("bf_status", {"id": bf_id, "status": "done",
                                    "credentials": len(rec["credentials_found"])})
        _save_bf_job(bf_id)
    except Exception as exc:
        rec["status"] = "error"
        rec["completed_at"] = datetime.now().isoformat()
        socketio.emit("bf_status", {"id": bf_id, "status": "error", "msg": str(exc)})


def _sched_run(target, mode, api_token, opts):
    scan_id = uuid.uuid4().hex[:8]
    rec = _make_record(scan_id, target, mode)
    _scans[scan_id] = rec
    socketio.emit("scheduled_scan_started", {"scan_id": scan_id, "target": target})
    _run(scan_id, target, mode, api_token, opts)


def _run_auto_pentest(job_id, target, api_token, opts, wpscan_mode, do_bf, bf_wordlist, bf_usernames):
    """Run full pentest pipeline: WPScan → WP Tools → Exploit Engine → BruteForce."""
    rec     = _auto_jobs[job_id]
    stop_ev = rec["stop_event"]

    def _phase(phase, status, msg=""):
        rec["phases"][phase] = {"status": status, "msg": msg}
        socketio.emit("auto_progress", {
            "id": job_id, "phase": phase, "status": status, "msg": msg
        })

    def _aline(line):
        socketio.emit("auto_line", {"id": job_id, "line": line})

    try:
        # ── Phase 1: WPScan ───────────────────────────────────────────────────
        _phase("wpscan", "running", f"Running WPScan ({SCAN_MODES[wpscan_mode]['label']})…")
        _aline(f"[*] ── WPScan ({SCAN_MODES[wpscan_mode]['label']}) ──────────────────")
        scan_id  = uuid.uuid4().hex[:8]
        scan_rec = _make_record(scan_id, target, wpscan_mode)
        scan_rec["auto_mirror"] = job_id
        _scans[scan_id] = scan_rec
        rec["scan_id"] = scan_id
        _run(scan_id, target, wpscan_mode, api_token, opts)

        if stop_ev.is_set():
            _phase("wpscan", "stopped", "Stopped by user")
            rec["status"] = "stopped"
            socketio.emit("auto_done", {"id": job_id, "status": "stopped"})
            return

        found_users = []
        vuln_count  = 0
        if scan_rec.get("json_data"):
            s          = _summary(scan_rec["json_data"])
            found_users = s.get("users", [])
            vuln_count  = s.get("vuln_count", 0)
        _phase("wpscan", "done", f"{vuln_count} vuln(s) · {len(found_users)} user(s) found")

        # ── Phase 2: WP Tools ─────────────────────────────────────────────────
        _phase("wp_tools", "running", "Running WP Tools audit…")
        _aline("[*] ── WP Tools Audit ──────────────────────────────────────")
        wp_job_id = uuid.uuid4().hex[:8]
        _wp_jobs[wp_job_id] = {
            "id": wp_job_id, "targets": [target], "target": target,
            "started_at": datetime.now().isoformat(), "completed_at": None,
            "stop_event": stop_ev, "status": "running", "results": [],
            "auto_mirror": job_id,
        }
        rec["wp_job_id"] = wp_job_id
        _wp_run_all(wp_job_id, list(wp_tools.TOOLS.keys()), target, opts)

        if stop_ev.is_set():
            _phase("wp_tools", "stopped", "Stopped by user")
            rec["status"] = "stopped"
            socketio.emit("auto_done", {"id": job_id, "status": "stopped"})
            return

        _phase("wp_tools", "done", f"{len(_wp_jobs[wp_job_id]['results'])} tool result(s)")

        # ── Phase 3: Exploit Engine ───────────────────────────────────────────
        _phase("exploit", "running", "Running Exploit Engine…")
        _aline("[*] ── Exploit Engine ─────────────────────────────────────")
        exploit_job_id = uuid.uuid4().hex[:8]
        _exploit_jobs[exploit_job_id] = {
            "id": exploit_job_id, "targets": [target], "target": target,
            "started_at": datetime.now().isoformat(), "completed_at": None,
            "stop_event": stop_ev, "status": "running", "results": [],
        }
        rec["exploit_job_id"] = exploit_job_id
        current = {"url": target}

        def _eemit(kind, payload):
            if kind == "line":
                socketio.emit("exploit_line", {"id": exploit_job_id, "line": payload})
                _aline(payload)
            elif kind == "result":
                full = {**payload, "target": current["url"]}
                socketio.emit("exploit_result", {"id": exploit_job_id, **full})
                _exploit_jobs[exploit_job_id]["results"].append(full)
                status = full.get("status", "")
                label  = full.get("label",  "")
                _aline(f"[{'✓' if status == 'CONFIRMED' else '!'if status == 'POTENTIAL' else 'i'}] {label} — {status}")

        wpscan_json = scan_rec.get("json_data")
        exploit_engine.run_exploit_engine(target, wpscan_json, stop_ev, _eemit, opts)
        ex_status = "stopped" if stop_ev.is_set() else "done"
        _exploit_jobs[exploit_job_id]["status"] = ex_status
        _exploit_jobs[exploit_job_id]["completed_at"] = datetime.now().isoformat()
        socketio.emit("exploit_status", {"id": exploit_job_id, "status": ex_status})

        confirmed = sum(1 for r in _exploit_jobs[exploit_job_id]["results"] if r.get("status") == "CONFIRMED")
        potential = sum(1 for r in _exploit_jobs[exploit_job_id]["results"] if r.get("status") == "POTENTIAL")
        _phase("exploit", ex_status, f"{confirmed} confirmed · {potential} potential")

        if stop_ev.is_set():
            rec["status"] = "stopped"
            socketio.emit("auto_done", {"id": job_id, "status": "stopped"})
            return

        # ── Phase 4: BruteForce ───────────────────────────────────────────────
        bf_users = bf_usernames if bf_usernames else found_users
        if do_bf and bf_users:
            _phase("bruteforce", "running", f"BruteForce — {len(bf_users)} user(s)…")
            _aline(f"[*] ── BruteForce — {len(bf_users)} user(s) ────────────────────")
            bf_id    = uuid.uuid4().hex[:8]
            wordlist = bf_wordlist or "/usr/share/wordlists/rockyou.txt"
            _bf_scans[bf_id] = {
                "id": bf_id, "target": target,
                "started_at": datetime.now().isoformat(), "completed_at": None,
                "stop_event": stop_ev, "status": "running",
                "process": None, "credentials_found": [], "cli_output": [],
                "auto_mirror": job_id,
            }
            rec["bf_id"] = bf_id
            _run_bf(bf_id, target, ",".join(bf_users[:20]), wordlist, api_token, opts)
            creds     = len(_bf_scans[bf_id].get("credentials_found", []))
            bf_status = "stopped" if stop_ev.is_set() else "done"
            _phase("bruteforce", bf_status, f"{creds} credential(s) found")
        elif do_bf and not bf_users:
            _phase("bruteforce", "skipped", "No users found to test")
        else:
            _phase("bruteforce", "skipped", "BruteForce disabled")

        rec["status"] = "stopped" if stop_ev.is_set() else "done"
        rec["completed_at"] = datetime.now().isoformat()
        socketio.emit("auto_done", {"id": job_id, "status": rec["status"],
                                    "scan_id": rec.get("scan_id"),
                                    "wp_job_id": rec.get("wp_job_id"),
                                    "exploit_job_id": rec.get("exploit_job_id"),
                                    "bf_id": rec.get("bf_id")})
    except Exception as exc:
        rec["status"] = "error"
        rec["completed_at"] = datetime.now().isoformat()
        socketio.emit("auto_done", {"id": job_id, "status": "error", "msg": str(exc)})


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
    # Accept a client-supplied ID so the frontend can set _activeScanId before the fetch
    client_id = (data.get("scan_id") or "").strip()
    if re.match(r'^[a-z0-9]{8,16}$', client_id) and client_id not in _scans:
        scan_id = client_id
    else:
        scan_id = uuid.uuid4().hex[:8]
    rec = _make_record(scan_id, target, mode)
    _scans[scan_id] = rec
    threading.Thread(target=_run, args=(scan_id, target, mode, api_token, opts), daemon=True).start()
    return jsonify({"id": scan_id, "target": target, "mode": mode})


@app.route("/api/scan/<scan_id>/output")
def api_scan_output(scan_id):
    rec = _scans.get(scan_id)
    if not rec:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"lines": list(rec["cli_output"]), "status": rec["status"]})


@app.route("/api/scan/<scan_id>/stop", methods=["POST"])
def api_stop(scan_id):
    rec = _scans.get(scan_id)
    if not rec:
        return jsonify({"error": "Not found"}), 404
    rec["stop_event"].set()
    p = rec.get("process")
    if p:
        try: p.terminate()
        except OSError: pass
    return jsonify({"ok": True})


@app.route("/api/history")
def api_history():
    out = []
    for rec in _scans.values():
        out.append({
            "id": rec["id"], "type": "wpscan",
            "target": rec["target"], "mode_label": rec["mode_label"],
            "status": rec["status"], "started_at": rec["started_at"],
            "completed_at": rec.get("completed_at"), "reports_ready": rec["reports_ready"],
        })
    for rec in _wp_jobs.values():
        out.append({
            "id": rec.get("id",""), "type": "wp_tools",
            "target": rec.get("target",""), "targets": rec.get("targets",[]),
            "status": rec.get("status",""), "started_at": rec.get("started_at",""),
            "completed_at": rec.get("completed_at"),
        })
    for rec in _exploit_jobs.values():
        confirmed = sum(1 for r in rec.get("results",[]) if r.get("status")=="CONFIRMED")
        out.append({
            "id": rec.get("id",""), "type": "exploit",
            "target": rec.get("target",""), "targets": rec.get("targets",[]),
            "status": rec.get("status",""), "started_at": rec.get("started_at",""),
            "completed_at": rec.get("completed_at"), "confirmed": confirmed,
        })
    for rec in _bf_scans.values():
        out.append({
            "id": rec.get("id",""), "type": "bruteforce",
            "target": rec.get("target",""),
            "status": rec.get("status",""), "started_at": rec.get("started_at",""),
            "completed_at": rec.get("completed_at"),
            "credentials_found": len(rec.get("credentials_found",[])),
        })
    out.sort(key=lambda x: x.get("started_at",""), reverse=True)
    return jsonify(out[:60])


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


@app.route("/api/reports/summary/html")
def dl_summary_html():
    done = [r for r in _scans.values() if r.get("reports_ready") and r.get("json_data")]
    if not done:
        return jsonify({"error": "No completed scans available"}), 404
    html = _summary_html_report(done)
    now  = datetime.now().strftime("%Y%m%d_%H%M")
    return send_file(BytesIO(html.encode("utf-8")), mimetype="text/html",
                     as_attachment=True, download_name=f"wpscan_summary_{now}.html")


@app.route("/api/reports/summary/pdf")
def dl_summary_pdf():
    done = [r for r in _scans.values() if r.get("reports_ready") and r.get("json_data")]
    if not done:
        return jsonify({"error": "No completed scans available"}), 404
    pdf  = _summary_pdf_report(done)
    now  = datetime.now().strftime("%Y%m%d_%H%M")
    return send_file(BytesIO(pdf), mimetype="application/pdf",
                     as_attachment=True, download_name=f"wpscan_summary_{now}.pdf")


@app.route("/api/reports/full/html")
def dl_full_html():
    scans        = [r for r in _scans.values() if r.get("reports_ready") and r.get("json_data")]
    wp_jobs_done = list(_wp_jobs.values())
    exploit_done = list(_exploit_jobs.values())
    bf_done      = list(_bf_scans.values())
    if not scans and not wp_jobs_done and not exploit_done and not bf_done:
        return jsonify({"error": "No scan data available yet"}), 404
    html = _full_html_report(scans, wp_jobs_done, exploit_done, bf_done)
    now  = datetime.now().strftime("%Y%m%d_%H%M")
    return send_file(BytesIO(html.encode("utf-8")), mimetype="text/html",
                     as_attachment=True, download_name=f"full_assessment_{now}.html")


@app.route("/api/reports/full/pdf")
def dl_full_pdf():
    scans        = [r for r in _scans.values() if r.get("reports_ready") and r.get("json_data")]
    wp_jobs_done = list(_wp_jobs.values())
    exploit_done = list(_exploit_jobs.values())
    bf_done      = list(_bf_scans.values())
    if not scans and not wp_jobs_done and not exploit_done and not bf_done:
        return jsonify({"error": "No scan data available yet"}), 404
    pdf = _full_pdf_report(scans, wp_jobs_done, exploit_done, bf_done)
    now = datetime.now().strftime("%Y%m%d_%H%M")
    return send_file(BytesIO(pdf), mimetype="application/pdf",
                     as_attachment=True, download_name=f"full_assessment_{now}.pdf")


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
            while True:
                raw = proc.stdout.readline()
                if not raw:
                    break
                line = _strip(raw.rstrip("\r\n"))
                if line:
                    socketio.emit("update_line", {"line": line})
                    _gsleep(0)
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
    _bf_scans[bf_id] = {
        "id": bf_id, "target": target,
        "started_at": datetime.now().isoformat(), "completed_at": None,
        "stop_event": threading.Event(), "status": "running", "process": None,
        "credentials_found": [], "cli_output": [],
    }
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
        except OSError: pass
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


def _vuln_detail_card(vuln: dict, component: str = "") -> str:
    """Render a full-detail vulnerability card (HTML)."""
    def _esc(x): return (str(x) or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
    title      = _esc(vuln.get("title") or "Unknown")
    refs       = vuln.get("references") or {}
    cves       = refs.get("cve") or []
    wpids      = refs.get("wpvulndb") or []
    urls       = refs.get("url") or []
    exploitdb  = refs.get("exploitdb") or []
    msf        = refs.get("metasploit") or []
    cvss_obj   = vuln.get("cvss") or {}
    cvss_score = cvss_obj.get("score") or ""
    cvss_sev   = (cvss_obj.get("severity") or "").upper()
    cvss_vec   = cvss_obj.get("vector") or ""
    vuln_type  = _esc(vuln.get("vuln_type") or "")
    fixed_in   = _esc(vuln.get("fixed_in") or "")
    desc       = _esc(vuln.get("description") or "")

    SEV_C = {"CRITICAL":"#f85149","HIGH":"#ff7b72","MEDIUM":"#d29922","LOW":"#3fb950"}
    border_c = SEV_C.get(cvss_sev, "#da3633")
    sev_c    = SEV_C.get(cvss_sev, "#8b949e")

    badges = ""
    if cvss_score:
        badges += f'<span class="badge-sev" style="color:{sev_c};border-color:{sev_c};">CVSS {cvss_score}</span>'
    if cvss_sev:
        badges += f'<span class="badge-sev" style="color:{sev_c};border-color:{sev_c};">{cvss_sev}</span>'
    if vuln_type:
        badges += f'<span class="badge-plugin">{vuln_type}</span>'
    if component:
        badges += f'<span class="badge-plugin">{_esc(component)}</span>'
    for cve in cves:
        badges += f'<a href="https://nvd.nist.gov/vuln/detail/CVE-{cve}" target="_blank" class="badge-cve">CVE-{cve}</a>'
    for wpid in wpids:
        badges += f'<a href="https://wpscan.com/vulnerability/{wpid}" target="_blank" class="badge-cve">WPScan DB</a>'
    for edb in exploitdb:
        badges += f'<a href="https://www.exploit-db.com/exploits/{edb}" target="_blank" class="badge-sev" style="color:#f85149;border-color:#f85149;">ExploitDB</a>'
    if msf:
        badges += '<span class="badge-sev" style="color:#f85149;border-color:#f85149;">Metasploit</span>'

    extra = ""
    if fixed_in:
        extra += f'<div class="vd-row"><span class="vd-label">Fixed in:</span> <span class="vd-val" style="color:#3fb950;">v{fixed_in}</span></div>'
    if cvss_vec:
        extra += f'<div class="vd-row"><span class="vd-label">CVSS Vector:</span> <code>{cvss_vec}</code></div>'
    if desc:
        extra += f'<div class="vd-row"><span class="vd-label">Description:</span> {desc}</div>'
    if urls:
        links_html = " ".join(f'<a href="{_esc(u)}" target="_blank" class="vd-link">{_esc(u[:60])}</a>' for u in urls[:4])
        extra += f'<div class="vd-row"><span class="vd-label">References:</span> {links_html}</div>'

    body = f'<div class="vd-body">{extra}</div>' if extra else ""
    return f"""    <div class="card" style="border-left:4px solid {border_c};">
      <div class="card-header">
        <span class="status-badge" style="background:{border_c};">VULNERABLE</span>
        <span class="title">{title}</span>
        <div class="badges">{badges}</div>
      </div>{body}
    </div>"""


def _report_css() -> str:
    return """
  *, *::before, *::after { box-sizing: border-box; }
  body { background:#0d1117; color:#c9d1d9; font-family:'Segoe UI',system-ui,sans-serif; margin:0; padding:24px; }
  h1 { color:#58a6ff; font-size:1.6rem; margin-bottom:4px; }
  h2 { color:#79c0ff; font-size:1.05rem; margin:28px 0 12px; border-bottom:1px solid #30363d; padding-bottom:6px; }
  h3 { color:#58a6ff; font-size:.95rem; margin:18px 0 8px; }
  .meta { color:#8b949e; font-size:.85rem; margin-bottom:8px; }
  .meta b { color:#c9d1d9; }
  hr { border:none; border-top:1px solid #30363d; margin:20px 0; }
  .summary-bar { display:flex; gap:12px; flex-wrap:wrap; margin-bottom:28px; }
  .sb-item { background:#161b22; border:1px solid #30363d; border-radius:8px; padding:14px 20px; text-align:center; min-width:110px; flex:1; }
  .sb-item .num { font-size:2rem; font-weight:700; }
  .sb-item .lbl { font-size:.75rem; color:#8b949e; margin-top:4px; }
  .sb-item.vuln .num { color:#f85149; }
  .sb-item.ok   .num { color:#3fb950; }
  .sb-item.info .num { color:#58a6ff; }
  .sb-item.warn .num { color:#d29922; }
  section { margin-bottom:28px; }
  .card { background:#161b22; border:1px solid #30363d; border-radius:8px; margin-bottom:10px; overflow:hidden; }
  .card-header { padding:12px 16px; display:flex; flex-wrap:wrap; align-items:center; gap:8px; background:#1c2128; }
  .status-badge { font-size:.7rem; font-weight:700; padding:3px 8px; border-radius:20px; color:#fff; letter-spacing:.04em; white-space:nowrap; }
  .title { font-weight:600; color:#e6edf3; flex:1; min-width:140px; }
  .badges { display:flex; gap:6px; flex-wrap:wrap; margin-left:auto; }
  .badge-cve { font-size:.75rem; background:#0d419d22; border:1px solid #1f6feb; color:#58a6ff; padding:2px 8px; border-radius:4px; text-decoration:none; }
  .badge-cve:hover { background:#1f6feb33; }
  .badge-plugin { font-size:.75rem; background:#21262d; color:#8b949e; padding:2px 8px; border-radius:4px; border:1px solid #30363d; }
  .badge-sev { font-size:.75rem; background:transparent; padding:2px 8px; border-radius:4px; border:1px solid; font-weight:600; }
  .vd-body { padding:10px 16px 12px; border-top:1px solid #30363d; font-size:.82rem; display:flex; flex-direction:column; gap:5px; }
  .vd-row { display:flex; gap:8px; align-items:flex-start; }
  .vd-label { color:#8b949e; font-size:.75rem; text-transform:uppercase; letter-spacing:.04em; min-width:90px; padding-top:1px; }
  .vd-val { color:#c9d1d9; }
  .vd-link { color:#58a6ff; font-size:.78rem; text-decoration:none; word-break:break-all; }
  .vd-link:hover { text-decoration:underline; }
  table { width:100%; border-collapse:collapse; background:#161b22; border-radius:8px; overflow:hidden; margin-bottom:12px; font-size:.86rem; }
  th { background:#21262d; color:#8b949e; text-transform:uppercase; font-size:.72rem; letter-spacing:.05em; padding:8px 12px; text-align:left; border-bottom:1px solid #30363d; }
  td { padding:8px 12px; border-bottom:1px solid #21262d; }
  tr:last-child td { border-bottom:none; }
  tr:hover td { background:#1c2128; }
  code { background:#21262d; padding:.1em .4em; border-radius:3px; font-size:.82em; }
  .url-cell { color:#58a6ff; word-break:break-all; }
  .num-cell { text-align:center; font-weight:700; }
  .confirmed-num { color:#f85149; }
  .pass { color:#3fb950; } .fail { color:#f85149; } .warn-c { color:#d29922; }
  pre { background:#010409; border:1px solid #30363d; border-radius:8px; padding:1rem; font-size:.75rem; overflow-x:auto; white-space:pre-wrap; word-break:break-all; color:#c9d1d9; max-height:500px; overflow-y:auto; font-family:monospace; }
  .section-block { border:1px solid #30363d; border-radius:10px; margin-bottom:24px; overflow:hidden; }
  .section-block-header { background:#161b22; border-bottom:2px solid #388bfd; padding:12px 18px; display:flex; align-items:center; gap:10px; }
  .section-block-header .sbl-url { font-size:.95rem; font-weight:700; color:#58a6ff; flex:1; word-break:break-all; }
  .section-block-body { padding:16px 18px; }
  footer { margin-top:40px; border-top:1px solid #21262d; padding-top:12px; color:#8b949e; font-size:.8rem; }"""


def _html_report(rec: dict) -> str:
    d = rec["json_data"]
    s = _summary(d)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _esc(x):
        return (str(x) or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")

    wp_status_color = {"insecure": "#f85149", "outdated": "#d29922"}.get(s["wp_status"], "#3fb950")
    wp_badge_lbl = {"insecure": "INSECURE", "outdated": "OUTDATED"}.get(
        s["wp_status"], "UP TO DATE" if s["wp_status"] == "latest" else (s["wp_status"] or "UNKNOWN").upper())

    wp_vuln_cards  = "\n".join(_vuln_detail_card(v) for v in s["wp_vulns"])
    plugin_vuln_cards = "\n".join(
        _vuln_detail_card(v, component=p["slug"])
        for p in s["plugins"] for v in p["vulns"]
    )
    theme_vuln_cards = "\n".join(
        _vuln_detail_card(v, component=t["slug"])
        for t in s["themes"] for v in t["vulns"]
    )

    plugin_rows = "".join(
        f"""<tr>
          <td class="url-cell"><code>{_esc(p["slug"])}</code></td>
          <td>{_esc(p["version"])}</td>
          <td>{'<span class="badge-sev" style="color:#f85149;border-color:#f85149;">VULNERABLE</span>' if p["vulns"] else '<span class="badge-plugin">Clean</span>'}</td>
          <td class="num-cell {'confirmed-num' if p['vulns'] else ''}">{len(p["vulns"])}</td>
        </tr>"""
        for p in s["plugins"]
    )
    theme_rows = "".join(
        f"""<tr>
          <td class="url-cell"><code>{_esc(t["slug"])}</code></td>
          <td>{_esc(t["version"])}</td>
          <td>{'<span class="badge-sev" style="color:#f85149;border-color:#f85149;">VULNERABLE</span>' if t["vulns"] else '<span class="badge-plugin">Clean</span>'}</td>
        </tr>"""
        for t in s["themes"]
    )

    interesting_cards = "\n".join(
        f"""    <div class="card" style="border-left:4px solid #388bfd;">
      <div class="card-header">
        <span class="status-badge" style="background:#388bfd;">FINDING</span>
        <span class="title">{_esc(f.get("to_s", f.get("type", "")))}</span>
      </div>
      {"<div class='vd-body'><div class='vd-row'><span class='vd-label'>URL:</span><a href='" + _esc(f.get('url','')) + "' target='_blank' class='vd-link'>" + _esc(f.get('url','')) + "</a></div></div>" if f.get('url') else ""}
    </div>"""
        for f in s["interesting"]
    ) or "<p style='color:#8b949e;'>None found.</p>"

    users_block = (
        "<table><thead><tr><th>Username</th></tr></thead><tbody>" +
        "".join(f"<tr><td class='url-cell'>{_esc(u)}</td></tr>" for u in s["users"]) +
        "</tbody></table>"
        if s["users"] else "<p style='color:#8b949e;'>No users found.</p>"
    )
    cli_text = "\n".join(_esc(line) for line in rec.get("cli_output", []))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WP-Scan-GUI — Scan Report</title>
<style>{_report_css()}</style>
</head>
<body>
<h1>WP-Scan-<span style="color:#79c0ff;">GUI</span> — Scan Report</h1>
<p class="meta"><b>Generated:</b> {now} &nbsp;|&nbsp; <b>Author:</b> Mocsári Richárd · MRX</p>
<p class="meta">
  <b>Target:</b> {_esc(rec["target"])} &nbsp;|&nbsp;
  <b>Mode:</b> {_esc(rec["mode_label"])} &nbsp;|&nbsp;
  <b>Started:</b> {_esc(rec["started_at"][:19])} &nbsp;|&nbsp;
  <b>Completed:</b> {_esc((rec.get("completed_at") or "")[:19])}
</p>
<hr>

<div class="summary-bar">
  <div class="sb-item {'vuln' if s['vuln_count'] > 0 else 'ok'}"><div class="num">{s["vuln_count"]}</div><div class="lbl">Vulnerabilities</div></div>
  <div class="sb-item info"><div class="num">{len(s["plugins"])}</div><div class="lbl">Plugins</div></div>
  <div class="sb-item info"><div class="num">{len(s["themes"])}</div><div class="lbl">Themes</div></div>
  <div class="sb-item info"><div class="num">{len(s["users"])}</div><div class="lbl">Users Found</div></div>
  <div class="sb-item info"><div class="num">{len(s["interesting"])}</div><div class="lbl">Interesting</div></div>
</div>

<section>
  <h2>WordPress Core</h2>
  <div class="card" style="border-left:4px solid {wp_status_color};">
    <div class="card-header">
      <span class="status-badge" style="background:{wp_status_color};">{wp_badge_lbl}</span>
      <span class="title">WordPress {_esc(s["wp_version"])}</span>
      <div class="badges"><span class="badge-plugin">{len(s["wp_vulns"])} core vuln(s)</span></div>
    </div>
  </div>
  {wp_vuln_cards or "<p style='color:#8b949e;'>No core vulnerabilities found.</p>"}
</section>

<section>
  <h2>Plugins ({len(s["plugins"])})</h2>
  {"<table><thead><tr><th>Slug</th><th>Version</th><th>Status</th><th>Vulns</th></tr></thead><tbody>" + plugin_rows + "</tbody></table>\n" + plugin_vuln_cards if s["plugins"] else "<p style='color:#8b949e;'>No plugins found.</p>"}
</section>

<section>
  <h2>Themes ({len(s["themes"])})</h2>
  {"<table><thead><tr><th>Slug</th><th>Version</th><th>Status</th></tr></thead><tbody>" + theme_rows + "</tbody></table>\n" + theme_vuln_cards if s["themes"] else "<p style='color:#8b949e;'>No themes found.</p>"}
</section>

<section>
  <h2>Users ({len(s["users"])})</h2>
  {users_block}
</section>

<section>
  <h2>Interesting Findings ({len(s["interesting"])})</h2>
  {interesting_cards}
</section>

<section>
  <h2>Raw CLI Output</h2>
  <pre>{cli_text}</pre>
</section>

<footer>
  Generated by <b>WP-Scan-GUI</b> · For authorized penetration testing only ·
  CVE links: <a href="https://nvd.nist.gov/" style="color:#58a6ff;">NVD / NIST</a>
</footer>
</body></html>"""


def _pdf_report(rec: dict) -> bytes:
    d = rec["json_data"]
    s = _summary(d)
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2.5*cm, bottomMargin=2*cm)
    ST   = getSampleStyleSheet()
    BG   = colors.HexColor("#0d1117")
    CARD = colors.HexColor("#161b22")
    HDR  = colors.HexColor("#21262d")
    BORD = colors.HexColor("#30363d")
    ACC  = colors.HexColor("#58a6ff")
    ACC2 = colors.HexColor("#79c0ff")
    RED  = colors.HexColor("#f85149")
    YEL  = colors.HexColor("#d29922")
    GRN  = colors.HexColor("#3fb950")
    TXT  = colors.HexColor("#c9d1d9")
    MUT  = colors.HexColor("#8b949e")

    PAGE_W, PAGE_H = A4

    def _draw_bg(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(BG)
        canvas.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)
        canvas.restoreState()

    def ps(name, **kw):
        return ParagraphStyle(name, parent=kw.pop("parent", ST["Normal"]), **kw)

    title_s = ps("T",  textColor=ACC,  fontSize=20, spaceAfter=4,  spaceBefore=6,  fontName="Helvetica-Bold")
    by_s    = ps("BY", textColor=MUT,  fontSize=8,  spaceAfter=4)
    h2_s    = ps("H2", textColor=ACC2, fontSize=12, spaceAfter=6,  spaceBefore=16, fontName="Helvetica-Bold")
    body_s  = ps("B",  textColor=TXT,  fontSize=9,  spaceAfter=3)
    meta_s  = ps("M",  textColor=MUT,  fontSize=8,  spaceAfter=10)
    code_s  = ps("C",  textColor=TXT,  fontSize=7,  fontName="Courier",
                 backColor=colors.HexColor("#010409"), leftIndent=6, spaceAfter=1)
    vuln_s  = ps("V",  textColor=RED,  fontSize=8,  leftIndent=12, spaceAfter=2)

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

    def _vuln_row(title, cve_list=None, component=""):
        label  = f"[{component}]  " if component else ""
        cve_str = "  " + ", ".join(f"CVE-{c}" for c in cve_list) if cve_list else ""
        safe = (label + title + cve_str).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
        return Paragraph(f"⚠  {safe}", vuln_s)

    story = []
    story.append(Paragraph("WP-Scan-GUI — Scan Report", title_s))
    story.append(Paragraph("Készítette <b>Mocsári Richárd</b>  ·  Made by MRX", by_s))
    story.append(Paragraph(
        f"Target: <b>{rec['target']}</b>  |  Mode: <b>{rec['mode_label']}</b>  |  "
        f"Date: <b>{rec['started_at'][:19]}</b>", meta_s))
    story.append(HRFlowable(width="100%", thickness=0.5, color=BORD, spaceAfter=10))

    story.append(Paragraph("Summary", h2_s))
    vc     = s["vuln_count"]
    vc_col = "#f85149" if vc > 0 else "#3fb950"
    stat_data = [
        ["Vulnerabilities", "Plugins", "Themes", "Users"],
        [
            Paragraph(f'<font color="{vc_col}"><b>{vc}</b></font>', body_s),
            Paragraph(f'<font color="#58a6ff"><b>{len(s["plugins"])}</b></font>', body_s),
            Paragraph(f'<font color="#58a6ff"><b>{len(s["themes"])}</b></font>', body_s),
            Paragraph(f'<font color="#58a6ff"><b>{len(s["users"])}</b></font>', body_s),
        ],
    ]
    st_tbl = Table(stat_data, colWidths=[4.25*cm]*4)
    st_tbl.setStyle(tbl_style([
        ("FONTSIZE",      (0,1),(-1,-1), 16),
        ("ALIGN",         (0,0),(-1,-1), "CENTER"),
        ("VALIGN",        (0,0),(-1,-1), "MIDDLE"),
        ("TOPPADDING",    (0,1),(-1,-1), 10),
        ("BOTTOMPADDING", (0,1),(-1,-1), 10),
    ]))
    story.append(st_tbl)
    story.append(Spacer(1, .3*cm))

    story.append(Paragraph("WordPress Core", h2_s))
    wp_c = "#f85149" if s["wp_status"] == "insecure" else ("#d29922" if s["wp_status"] == "outdated" else "#3fb950")
    story.append(Paragraph(
        f'Version: <b>{s["wp_version"]}</b>   Status: <font color="{wp_c}"><b>{(s["wp_status"] or "Unknown").upper()}</b></font>',
        body_s))
    for v in s["wp_vulns"]:
        cves = (v.get("references") or {}).get("cve") or []
        story.append(_vuln_row(v.get("title", ""), cves))
    if not s["wp_vulns"]:
        story.append(Paragraph("No core vulnerabilities found.", meta_s))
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
                story.append(_vuln_row(v.get("title", ""), cves, component=p["slug"]))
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
        for t in s["themes"]:
            for v in t["vulns"]:
                cves = (v.get("references") or {}).get("cve") or []
                story.append(_vuln_row(v.get("title", ""), cves, component=t["slug"]))
    else:
        story.append(Paragraph("No themes found.", meta_s))
    story.append(Spacer(1, .2*cm))

    story.append(Paragraph("Users", h2_s))
    story.append(Paragraph(", ".join(s["users"]) if s["users"] else "None found.", body_s))
    story.append(Spacer(1, .2*cm))

    if s["interesting"]:
        story.append(Paragraph("Interesting Findings", h2_s))
        for f in s["interesting"]:
            safe = f.get("to_s", f.get("type","")).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            story.append(Paragraph(f"• {safe}", body_s))
        story.append(Spacer(1, .2*cm))

    story.append(Paragraph("Raw CLI Output", h2_s))
    for line in rec.get("cli_output", [])[:150]:
        if line.strip():
            safe = line.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            story.append(Paragraph(safe[:200], code_s))

    doc.build(story, onFirstPage=_draw_bg, onLaterPages=_draw_bg)
    return buf.getvalue()


# ── Summary (all scans) reports ─────────────────────────────────────────────────

def _summary_html_report(scans: list) -> str:
    now  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    summaries = [(rec, _summary(rec["json_data"])) for rec in scans]
    total_vulns   = sum(s["vuln_count"] for _, s in summaries)
    total_plugins = sum(len(s["plugins"]) for _, s in summaries)
    total_users   = sum(len(s["users"])   for _, s in summaries)

    def _esc(x):
        return (str(x) or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

    def _status_badge(status):
        cls = {"insecure": "danger", "outdated": "warning"}.get(status, "success")
        lbl = {"insecure": "Insecure", "outdated": "Outdated"}.get(status, "Up to date" if status == "latest" else status or "Unknown")
        return f'<span class="badge badge-{cls}">{lbl}</span>'

    # Overview table rows
    overview_rows = ""
    for rec, s in summaries:
        vc   = s["vuln_count"]
        vcol = "#f85149" if vc > 0 else "#3fb950"
        overview_rows += f"""<tr>
          <td class="url-cell"><code>{_esc(rec["target"])}</code></td>
          <td>{_esc(rec["mode_label"])}</td>
          <td>{_esc(rec["started_at"][:19])}</td>
          <td>{_status_badge(s["wp_status"])} <small>{_esc(s["wp_version"])}</small></td>
          <td style="color:{vcol};font-weight:700;text-align:center">{vc}</td>
          <td style="text-align:center">{len(s["plugins"])}</td>
          <td style="text-align:center">{len(s["themes"])}</td>
          <td style="text-align:center">{len(s["users"])}</td>
        </tr>"""

    # Per-scan detail sections
    def _vuln_block(v):
        cves  = (v.get("references") or {}).get("cve") or []
        wpids = (v.get("references") or {}).get("wpvulndb") or []
        cvss  = (v.get("cvss") or {}).get("score")
        links = "".join(
            f' <a href="https://nvd.nist.gov/vuln/detail/CVE-{c}" target="_blank">CVE-{c}</a>'
            for c in cves
        ) + "".join(
            f' <a href="https://wpscan.com/vulnerability/{w}" target="_blank">WPScan</a>'
            for w in wpids
        )
        cvss_badge = f' <span class="cvss-badge">CVSS {cvss}</span>' if cvss else ""
        return f'<div class="vuln-row">⚠ {_esc(v.get("title",""))}{cvss_badge}{links}</div>'

    scan_sections = ""
    for idx, (rec, s) in enumerate(summaries, 1):
        vc   = s["vuln_count"]
        vcol = "#f85149" if vc > 0 else "#3fb950"

        vuln_detail = ""
        if s["wp_vulns"]:
            vuln_detail += '<div class="comp-lbl">WordPress Core</div>'
            vuln_detail += "".join(_vuln_block(v) for v in s["wp_vulns"])
        for p in s["plugins"]:
            if p["vulns"]:
                vuln_detail += f'<div class="comp-lbl">Plugin: <code>{_esc(p["slug"])}</code></div>'
                vuln_detail += "".join(_vuln_block(v) for v in p["vulns"])
        for t in s["themes"]:
            if t["vulns"]:
                vuln_detail += f'<div class="comp-lbl">Theme: <code>{_esc(t["slug"])}</code></div>'
                vuln_detail += "".join(_vuln_block(v) for v in t["vulns"])

        plugin_list = ", ".join(
            f'<span class="{"vuln-plug" if p["vulns"] else "ok-plug"}">{_esc(p["slug"])}</span>'
            for p in s["plugins"]
        ) or '<span class="muted">None found</span>'

        user_list = ", ".join(_esc(u) for u in s["users"]) or '<span class="muted">None found</span>'

        scan_sections += f"""
<div class="scan-block">
  <div class="scan-header">
    <span class="scan-num">#{idx}</span>
    <span class="scan-url">{_esc(rec["target"])}</span>
    <div class="scan-meta-badges">
      <span class="meta-badge mode">{_esc(rec["mode_label"])}</span>
      <span class="meta-badge date">{_esc(rec["started_at"][:19])}</span>
      <span class="meta-badge {"vuln" if vc > 0 else "clean"}">{vc} {'vulnerability' if vc == 1 else 'vulnerabilities'}</span>
    </div>
  </div>
  <div class="scan-body">
    <div class="scan-stats">
      <div class="ss-item"><div class="ss-val" style="color:{vcol}">{vc}</div><div class="ss-lbl">Vulns</div></div>
      <div class="ss-item"><div class="ss-val">{len(s["plugins"])}</div><div class="ss-lbl">Plugins</div></div>
      <div class="ss-item"><div class="ss-val">{len(s["themes"])}</div><div class="ss-lbl">Themes</div></div>
      <div class="ss-item"><div class="ss-val">{len(s["users"])}</div><div class="ss-lbl">Users</div></div>
      <div class="ss-item"><div class="ss-val">{_esc(s["wp_version"])}</div><div class="ss-lbl">WP Version</div></div>
    </div>
    {"<div class='vuln-section'>" + vuln_detail + "</div>" if vuln_detail else ""}
    <div class="detail-row"><span class="detail-lbl">Plugins:</span> {plugin_list}</div>
    <div class="detail-row"><span class="detail-lbl">Users:</span> {user_list}</div>
    {"".join(f'<div class="finding-row">• {_esc(f.get("to_s", f.get("type","")))}</div>' for f in s["interesting"][:5])}
  </div>
</div>"""

    vc_color = "#f85149" if total_vulns > 0 else "#3fb950"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WP-Scan-GUI — Summary Report</title>
<style>
*, *::before, *::after {{ box-sizing: border-box; }}
body {{ background:#0d1117; color:#c9d1d9; font-family:'Segoe UI',system-ui,sans-serif; margin:0; padding:28px; }}
a {{ color:#58a6ff; }}
h1 {{ color:#58a6ff; font-size:1.7rem; margin-bottom:4px; font-weight:800; }}
h2 {{ color:#79c0ff; font-size:1.05rem; margin:28px 0 10px; border-bottom:1px solid #30363d; padding-bottom:6px; }}
.meta {{ color:#8b949e; font-size:.85rem; margin-bottom:24px; }}
.meta b {{ color:#c9d1d9; }}
hr {{ border:none; border-top:1px solid #30363d; margin:20px 0; }}

/* Global stats */
.global-bar {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:32px; }}
.gb-item {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:14px 22px; text-align:center; flex:1; min-width:110px; }}
.gb-item .num {{ font-size:2.2rem; font-weight:800; }}
.gb-item .lbl {{ font-size:.72rem; color:#8b949e; margin-top:4px; text-transform:uppercase; letter-spacing:.05em; }}
.gb-item.v .num {{ color:{vc_color}; }}
.gb-item.p .num {{ color:#58a6ff; }}
.gb-item.t .num {{ color:#79c0ff; }}
.gb-item.u .num {{ color:#d29922; }}
.gb-item.s .num {{ color:#3fb950; }}

/* Overview table */
.ov-table {{ width:100%; border-collapse:collapse; background:#161b22; border-radius:8px; overflow:hidden; margin-bottom:32px; font-size:.83rem; }}
.ov-table th {{ background:#21262d; color:#8b949e; font-size:.7rem; text-transform:uppercase; letter-spacing:.05em; padding:8px 10px; text-align:left; border-bottom:1px solid #30363d; }}
.ov-table td {{ padding:8px 10px; border-top:1px solid #21262d; vertical-align:middle; }}
.ov-table tr:hover td {{ background:#1c2128; }}
.url-cell code {{ color:#58a6ff; font-size:.8rem; word-break:break-all; }}
.badge {{ display:inline-block; padding:.15em .5em; border-radius:3px; font-size:.72rem; font-weight:700; }}
.badge-danger  {{ background:#da3633; color:#fff; }}
.badge-warning {{ background:#9e6a03; color:#fff; }}
.badge-success {{ background:#2ea043; color:#fff; }}

/* Per-scan blocks */
.scan-block {{ border:1px solid #30363d; border-radius:10px; margin-bottom:24px; overflow:hidden; }}
.scan-header {{ background:#161b22; border-bottom:2px solid #388bfd; padding:12px 18px; display:flex; flex-wrap:wrap; align-items:center; gap:12px; }}
.scan-num {{ background:#21262d; color:#8b949e; font-size:.75rem; font-weight:700; padding:3px 8px; border-radius:4px; }}
.scan-url {{ color:#58a6ff; font-weight:700; font-size:.95rem; flex:1; word-break:break-all; }}
.scan-meta-badges {{ display:flex; gap:6px; flex-wrap:wrap; }}
.meta-badge {{ font-size:.72rem; padding:2px 8px; border-radius:10px; font-weight:600; }}
.meta-badge.mode {{ background:#21262d; color:#8b949e; border:1px solid #30363d; }}
.meta-badge.date {{ background:#21262d; color:#8b949e; border:1px solid #30363d; }}
.meta-badge.vuln {{ background:rgba(248,81,73,.15); color:#f85149; border:1px solid rgba(248,81,73,.3); }}
.meta-badge.clean {{ background:rgba(63,185,80,.12); color:#3fb950; border:1px solid rgba(63,185,80,.3); }}
.scan-body {{ padding:16px 18px; }}
.scan-stats {{ display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; }}
.ss-item {{ background:#0d1117; border:1px solid #30363d; border-radius:6px; padding:8px 14px; text-align:center; min-width:70px; }}
.ss-val {{ font-size:1.4rem; font-weight:700; }}
.ss-lbl {{ font-size:.65rem; color:#8b949e; margin-top:2px; text-transform:uppercase; }}
.vuln-section {{ background:#0d1117; border:1px solid #30363d; border-radius:6px; padding:10px 14px; margin-bottom:12px; }}
.vuln-row {{ border-left:3px solid #da3633; padding:4px 8px; margin:3px 0; background:#1a0a0a; border-radius:0 4px 4px 0; font-size:.82rem; }}
.vuln-row a {{ color:#79c0ff; font-size:.75rem; margin-left:4px; }}
.cvss-badge {{ background:rgba(218,54,51,.2); border:1px solid rgba(218,54,51,.4); color:#f85149; padding:1px 5px; border-radius:3px; font-size:.7rem; margin-left:4px; }}
.comp-lbl {{ color:#8b949e; font-size:.78rem; font-weight:700; margin:8px 0 3px; text-transform:uppercase; letter-spacing:.04em; }}
.detail-row {{ font-size:.82rem; margin-bottom:6px; }}
.detail-lbl {{ color:#8b949e; font-size:.75rem; font-weight:700; text-transform:uppercase; letter-spacing:.04em; margin-right:6px; }}
.vuln-plug {{ color:#f85149; font-size:.8rem; background:rgba(248,81,73,.1); padding:1px 5px; border-radius:3px; margin:1px; display:inline-block; }}
.ok-plug {{ color:#3fb950; font-size:.8rem; background:rgba(63,185,80,.08); padding:1px 5px; border-radius:3px; margin:1px; display:inline-block; }}
.finding-row {{ font-size:.8rem; color:#8b949e; margin:2px 0 2px 8px; }}
.muted {{ color:#8b949e; }}
footer {{ margin-top:40px; border-top:1px solid #21262d; padding-top:12px; color:#8b949e; font-size:.8rem; }}
</style>
</head>
<body>
<h1>WP-Scan-GUI — Summary Report</h1>
<p class="meta">
  <b>Generated:</b> {now} &nbsp;|&nbsp;
  <b>Total scans:</b> {len(scans)} &nbsp;|&nbsp;
  <b>Author:</b> Mocsári Richárd · MRX
</p>
<hr>

<div class="global-bar">
  <div class="gb-item v"><div class="num">{total_vulns}</div><div class="lbl">Total Vulnerabilities</div></div>
  <div class="gb-item s"><div class="num">{len(scans)}</div><div class="lbl">Scans Completed</div></div>
  <div class="gb-item p"><div class="num">{total_plugins}</div><div class="lbl">Plugins Found</div></div>
  <div class="gb-item u"><div class="num">{total_users}</div><div class="lbl">Users Found</div></div>
</div>

<h2>Scan Overview</h2>
<table class="ov-table">
  <thead><tr>
    <th>Target URL</th><th>Mode</th><th>Date</th><th>WP Version</th>
    <th style="text-align:center">Vulns</th>
    <th style="text-align:center">Plugins</th>
    <th style="text-align:center">Themes</th>
    <th style="text-align:center">Users</th>
  </tr></thead>
  <tbody>{overview_rows}</tbody>
</table>

<h2>Detailed Results</h2>
{scan_sections}

<footer>
  Generated by <b>WP-Scan-GUI</b> · For authorized penetration testing only ·
  CVE references: <a href="https://nvd.nist.gov/">NVD / NIST</a>
</footer>
</body>
</html>"""


def _summary_pdf_report(scans: list) -> bytes:
    summaries = [(rec, _summary(rec["json_data"])) for rec in scans]
    total_vulns   = sum(s["vuln_count"] for _, s in summaries)
    total_plugins = sum(len(s["plugins"]) for _, s in summaries)
    total_users   = sum(len(s["users"])   for _, s in summaries)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    buf = BytesIO()
    PAGE_W = A4[0] - 4*cm
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    ST   = getSampleStyleSheet()
    BG   = colors.HexColor("#0d1117")
    CARD = colors.HexColor("#161b22")
    HDR  = colors.HexColor("#1c2128")
    HDR2 = colors.HexColor("#21262d")
    BORD = colors.HexColor("#30363d")
    ACC  = colors.HexColor("#58a6ff")
    ACC2 = colors.HexColor("#79c0ff")
    RED  = colors.HexColor("#f85149")
    YEL  = colors.HexColor("#d29922")
    GRN  = colors.HexColor("#3fb950")
    TXT  = colors.HexColor("#c9d1d9")
    MUT  = colors.HexColor("#8b949e")
    TGT  = colors.HexColor("#388bfd")

    def ps(name, **kw):
        return ParagraphStyle(name, parent=kw.pop("parent", ST["Normal"]), **kw)

    title_s  = ps("T",   textColor=ACC,  fontSize=16, spaceAfter=6,  fontName="Helvetica-Bold", spaceBefore=4)
    by_s     = ps("BY",  textColor=MUT,  fontSize=8,  spaceAfter=6)
    meta_s   = ps("M",   textColor=MUT,  fontSize=8,  spaceAfter=14)
    h2_s     = ps("H2",  textColor=ACC2, fontSize=11, spaceAfter=6,  spaceBefore=14, fontName="Helvetica-Bold")
    tgt_s    = ps("TG",  textColor=ACC,  fontSize=10, spaceAfter=4,  spaceBefore=10, fontName="Helvetica-Bold")
    body_s   = ps("B",   textColor=TXT,  fontSize=9,  spaceAfter=3)
    vuln_s   = ps("V",   textColor=RED,  fontSize=8,  spaceAfter=2,  leftIndent=8)
    ok_s     = ps("OK",  textColor=GRN,  fontSize=8,  spaceAfter=2)
    code_s   = ps("C",   textColor=TXT,  fontSize=7,  fontName="Courier", spaceAfter=1, leftIndent=4, leading=10)
    lbl_s    = ps("LBL", textColor=MUT,  fontSize=7,  spaceAfter=1,  fontName="Helvetica-Bold")

    def tbl_style(extra=None):
        base = [
            ("BACKGROUND",     (0, 0), (-1, 0), HDR2),
            ("TEXTCOLOR",      (0, 0), (-1, 0), MUT),
            ("FONTSIZE",       (0, 0), (-1, 0), 7),
            ("FONTNAME",       (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID",           (0, 0), (-1, -1), 0.4, BORD),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CARD, HDR]),
            ("TEXTCOLOR",      (0, 1), (-1, -1), TXT),
            ("FONTSIZE",       (0, 1), (-1, -1), 8),
            ("TOPPADDING",     (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",  (0, 0), (-1, -1), 5),
            ("LEFTPADDING",    (0, 0), (-1, -1), 6),
            ("RIGHTPADDING",   (0, 0), (-1, -1), 6),
        ]
        if extra:
            base += extra
        return TableStyle(base)

    def _safe(x):
        return (str(x) or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

    def _draw_bg(canv, doc):
        canv.saveState()
        canv.setFillColor(BG)
        canv.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
        canv.restoreState()

    story = []
    story.append(Paragraph("WP-Scan-GUI — Summary Report", title_s))
    story.append(Paragraph(
        "Prepared by <b>Mocsári Richárd</b>  ·  MRX  ·  For authorized penetration testing only", by_s))
    story.append(Paragraph(
        f"Generated: <b>{now}</b>  |  Total scans: <b>{len(scans)}</b>", meta_s))
    story.append(HRFlowable(width="100%", thickness=0.5, color=BORD, spaceAfter=10))

    # ── Global summary bar ──
    story.append(Paragraph("Executive Summary", h2_s))
    vc_col = "#f85149" if total_vulns > 0 else "#3fb950"
    stat_data = [
        ["Scans", "Vulnerabilities", "Plugins", "Users"],
        [
            Paragraph(f'<font color="#58a6ff"><b>{len(scans)}</b></font>', body_s),
            Paragraph(f'<font color="{vc_col}"><b>{total_vulns}</b></font>', body_s),
            Paragraph(f'<font color="#58a6ff"><b>{total_plugins}</b></font>', body_s),
            Paragraph(f'<font color="#d29922"><b>{total_users}</b></font>', body_s),
        ],
    ]
    st_tbl = Table(stat_data, colWidths=[PAGE_W / 4] * 4)
    st_tbl.setStyle(tbl_style([
        ("FONTSIZE",      (0, 1), (-1, -1), 18),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 1), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 12),
    ]))
    story.append(st_tbl)
    story.append(Spacer(1, .4*cm))

    # ── Scan overview table ──
    story.append(Paragraph("Scan Overview", h2_s))
    ov_data = [["#", "Target URL", "Mode", "Date", "WP", "Vulns", "Plugins", "Users"]]
    for i, (rec, s) in enumerate(summaries, 1):
        vc   = s["vuln_count"]
        vcol = "#f85149" if vc > 0 else "#3fb950"
        ov_data.append([
            Paragraph(f"<b>{i}</b>", body_s),
            Paragraph(_safe(rec["target"]), ps(f"u{i}", textColor=ACC, fontSize=7, fontName="Courier")),
            Paragraph(_safe(rec["mode_label"]), body_s),
            Paragraph(_safe(rec["started_at"][:10]), body_s),
            Paragraph(_safe(s["wp_version"]), body_s),
            Paragraph(f'<font color="{vcol}"><b>{vc}</b></font>', body_s),
            Paragraph(f"<b>{len(s['plugins'])}</b>", body_s),
            Paragraph(f"<b>{len(s['users'])}</b>", body_s),
        ])
    ov_tbl = Table(ov_data,
                   colWidths=[.6*cm, PAGE_W*0.34, PAGE_W*0.14, 1.8*cm,
                               1.6*cm, 1.2*cm, 1.4*cm, 1.2*cm])
    ov_tbl.setStyle(tbl_style([
        ("ALIGN",  (0, 0), (0, -1), "CENTER"),
        ("ALIGN",  (5, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("WORDWRAP", (1, 1), (1, -1), True),
    ]))
    story.append(ov_tbl)
    story.append(Spacer(1, .4*cm))

    # ── Per-scan detail sections ──
    story.append(Paragraph("Detailed Results per Target", h2_s))

    for idx, (rec, s) in enumerate(summaries, 1):
        vc   = s["vuln_count"]
        vcol = "#f85149" if vc > 0 else "#3fb950"

        story.append(HRFlowable(width="100%", thickness=1.2, color=TGT, spaceAfter=4))
        story.append(Paragraph(
            f'<font color="#388bfd">&#9654;</font>  <b>#{idx}  {_safe(rec["target"])}</b>'
            f'  <font color="#8b949e">[{_safe(rec["mode_label"])}  ·  {_safe(rec["started_at"][:19])}]</font>',
            tgt_s))

        # Mini stat table for this scan
        mini_data = [
            ["Vulnerabilities", "Plugins", "Themes", "Users", "WP Version"],
            [
                Paragraph(f'<font color="{vcol}"><b>{vc}</b></font>', body_s),
                Paragraph(f"<b>{len(s['plugins'])}</b>", body_s),
                Paragraph(f"<b>{len(s['themes'])}</b>", body_s),
                Paragraph(f"<b>{len(s['users'])}</b>", body_s),
                Paragraph(f"<b>{_safe(s['wp_version'])}</b>", body_s),
            ],
        ]
        mini_tbl = Table(mini_data, colWidths=[PAGE_W / 5] * 5)
        mini_tbl.setStyle(tbl_style([
            ("FONTSIZE",      (0, 1), (-1, -1), 13),
            ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING",    (0, 1), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 1), (-1, -1), 8),
        ]))
        story.append(mini_tbl)
        story.append(Spacer(1, .2*cm))

        # Vulnerabilities
        all_vulns = []
        for v in s["wp_vulns"]:
            all_vulns.append(("WordPress Core", v))
        for p in s["plugins"]:
            for v in p["vulns"]:
                all_vulns.append((f'Plugin: {p["slug"]}', v))
        for t in s["themes"]:
            for v in t["vulns"]:
                all_vulns.append((f'Theme: {t["slug"]}', v))

        if all_vulns:
            story.append(Paragraph("Vulnerabilities:", lbl_s))
            vuln_rows = [["Component", "Title", "CVE"]]
            for comp, v in all_vulns:
                cves = (v.get("references") or {}).get("cve") or []
                cve_str = ", ".join(f"CVE-{c}" for c in cves) or "—"
                vuln_rows.append([
                    Paragraph(_safe(comp), ps(f"vc{idx}", textColor=YEL, fontSize=7)),
                    Paragraph(_safe(v.get("title", "")), ps(f"vt{idx}", textColor=RED, fontSize=7)),
                    Paragraph(_safe(cve_str), ps(f"vi{idx}", textColor=ACC, fontSize=7, fontName="Courier")),
                ])
            vt = Table(vuln_rows, colWidths=[PAGE_W*0.22, PAGE_W*0.55, PAGE_W*0.23])
            vt.setStyle(tbl_style())
            story.append(vt)
            story.append(Spacer(1, .15*cm))
        else:
            story.append(Paragraph("No vulnerabilities found.", ok_s))
            story.append(Spacer(1, .1*cm))

        # Users
        if s["users"]:
            story.append(Paragraph(f'Users found: <font color="#d29922">{_safe(", ".join(s["users"]))}</font>', body_s))

        # Interesting findings (top 3)
        for f in s["interesting"][:3]:
            txt = _safe(f.get("to_s", f.get("type", "")))
            if txt:
                story.append(Paragraph(f"• {txt[:120]}", ps(f"if{idx}", textColor=MUT, fontSize=7, leftIndent=6, spaceAfter=1)))

        story.append(Spacer(1, .3*cm))

    doc.build(story, onFirstPage=_draw_bg, onLaterPages=_draw_bg)
    return buf.getvalue()


# ── Full Assessment Report (all scan types combined) ───────────────────────────

def _full_pdf_report(scans: list, wp_jobs: list, exploit_jobs: list, bf_scans: list) -> bytes:
    """Generate comprehensive PDF covering all scan types."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    summaries = [(r, _summary(r["json_data"])) for r in scans if r.get("json_data")]
    total_vulns     = sum(s["vuln_count"] for _, s in summaries)
    total_confirmed = sum(
        sum(1 for r in j.get("results", []) if r.get("status") == "CONFIRMED")
        for j in exploit_jobs
    )
    total_creds = sum(len(b.get("credentials_found", [])) for b in bf_scans)
    all_targets = sorted(set(
        [r["target"] for r in scans] +
        [t for j in wp_jobs  for t in j.get("targets", [j.get("target","")])] +
        [t for j in exploit_jobs for t in j.get("targets", [j.get("target","")])] +
        [b.get("target","") for b in bf_scans if b.get("target")]
    ))

    if total_confirmed > 0 or total_creds > 0:
        risk, risk_hex = "CRITICAL", "#f85149"
    elif total_vulns > 10:
        risk, risk_hex = "HIGH",     "#ff7b72"
    elif total_vulns > 0:
        risk, risk_hex = "MEDIUM",   "#d29922"
    else:
        risk, risk_hex = "LOW",      "#3fb950"

    buf  = BytesIO()
    PW   = A4[0] - 4*cm
    doc  = SimpleDocTemplate(buf, pagesize=A4,
                             rightMargin=2*cm, leftMargin=2*cm,
                             topMargin=2.5*cm, bottomMargin=2*cm)

    BG   = colors.HexColor("#0d1117")
    CARD = colors.HexColor("#161b22")
    HDR  = colors.HexColor("#1c2128")
    BORD = colors.HexColor("#30363d")
    ACC  = colors.HexColor("#58a6ff")
    ACC2 = colors.HexColor("#79c0ff")
    RED  = colors.HexColor("#f85149")
    YEL  = colors.HexColor("#d29922")
    GRN  = colors.HexColor("#3fb950")
    TXT  = colors.HexColor("#c9d1d9")
    MUT  = colors.HexColor("#8b949e")
    RISK_C = colors.HexColor(risk_hex)

    ST = getSampleStyleSheet()

    def ps(name, **kw):
        return ParagraphStyle(name, parent=kw.pop("parent", ST["Normal"]), **kw)

    def _draw_bg(canv, doc):
        canv.setFillColor(BG)
        canv.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)

    def tbl(data, widths, extra=None):
        base = [
            ("BACKGROUND",  (0,0), (-1,0),  HDR),
            ("BACKGROUND",  (0,1), (-1,-1), CARD),
            ("TEXTCOLOR",   (0,0), (-1,-1), TXT),
            ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
            ("FONTNAME",    (0,1), (-1,-1), "Helvetica"),
            ("FONTSIZE",    (0,0), (-1,-1), 7.5),
            ("GRID",        (0,0), (-1,-1), 0.5, BORD),
            ("VALIGN",      (0,0), (-1,-1), "MIDDLE"),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [CARD, HDR]),
            ("LEFTPADDING",  (0,0), (-1,-1), 5),
            ("RIGHTPADDING", (0,0), (-1,-1), 5),
            ("TOPPADDING",   (0,0), (-1,-1), 3),
            ("BOTTOMPADDING",(0,0), (-1,-1), 3),
        ]
        if extra:
            base += extra
        return Table(data, colWidths=widths, style=TableStyle(base))

    T_H1   = ps("fpH1",  fontSize=14, textColor=ACC2, fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=6)
    T_H2   = ps("fpH2",  fontSize=10, textColor=TXT,  fontName="Helvetica-Bold", spaceBefore=8,  spaceAfter=4)
    T_BODY = ps("fpBod", fontSize=8,  textColor=TXT,  spaceAfter=3, leading=11)
    T_MUT  = ps("fpMut", fontSize=7,  textColor=MUT,  spaceAfter=2)
    T_RISK = ps("fpRsk", fontSize=18, textColor=RISK_C, fontName="Helvetica-Bold", spaceBefore=6, spaceAfter=8)
    T_RED  = ps("fpRed", fontSize=8,  textColor=RED,  fontName="Helvetica-Bold", spaceAfter=3)
    T_GRN  = ps("fpGrn", fontSize=8,  textColor=GRN,  spaceAfter=3)

    def hr():
        return HRFlowable(width="100%", thickness=0.5, color=BORD, spaceAfter=8, spaceBefore=4)

    story = []

    # ── Cover page ──────────────────────────────────────────────────────────────
    story += [
        Spacer(1, 0.8*cm),
        Paragraph("WP-Scan-GUI", ps("cov1", fontSize=24, textColor=ACC, fontName="Helvetica-Bold", spaceAfter=2)),
        Paragraph("Full Security Assessment Report", ps("cov2", fontSize=13, textColor=TXT, fontName="Helvetica-Bold", spaceAfter=6)),
        Paragraph(f"Generated: {now}", T_MUT),
        Paragraph(f"Target(s): {', '.join(all_targets) if all_targets else '—'}", T_MUT),
        Paragraph(f"Author: Mocsári Richárd · MRX", T_MUT),
        hr(),
        Paragraph(f"Overall Risk: {risk}", T_RISK),
    ]

    stats = [
        ["Metric", "Value"],
        ["Total Vulnerabilities (WPScan)", str(total_vulns)],
        ["Confirmed Exploits",             str(total_confirmed)],
        ["Credentials Found (BruteForce)", str(total_creds)],
        ["WPScan Runs",       str(len(scans))],
        ["WP Tool Audits",    str(len(wp_jobs))],
        ["Exploit Engine Runs", str(len(exploit_jobs))],
        ["BruteForce Runs",   str(len(bf_scans))],
    ]
    story.append(tbl(stats, [PW*0.72, PW*0.28]))
    story.append(Spacer(1, 0.5*cm))

    # ── Section 1: WPScan ───────────────────────────────────────────────────────
    if summaries:
        story.append(Paragraph("1. WordPress Vulnerability Scans", T_H1))
        for rec, s in summaries:
            wp_lbl = {"insecure":"INSECURE","outdated":"OUTDATED","latest":"UP TO DATE"}.get(
                s["wp_status"], (s["wp_status"] or "UNKNOWN").upper())
            story.append(Paragraph(
                f"Target: {rec['target']}  —  WP {s['wp_version']}  [{wp_lbl}]  —  {s['vuln_count']} vuln(s)",
                T_H2))

            all_vulns = list(s["wp_vulns"])
            for p in s["plugins"]:
                for v in p["vulns"]:
                    all_vulns.append({**v, "_comp": p["slug"]})
            for t2 in s["themes"]:
                for v in t2["vulns"]:
                    all_vulns.append({**v, "_comp": t2["slug"]})

            if all_vulns:
                rows = [["Component", "Title", "CVE", "CVSS", "Fixed In"]]
                for v in all_vulns:
                    cve   = ", ".join((v.get("references") or {}).get("cve", [])[:2])
                    cvss  = str((v.get("cvss") or {}).get("score", "")) if v.get("cvss") else ""
                    fixed = v.get("fixed_in") or ""
                    rows.append([v.get("_comp","core"), (v.get("title") or "")[:55], cve, cvss, fixed])
                story.append(tbl(rows, [PW*0.18, PW*0.40, PW*0.20, PW*0.08, PW*0.14]))
            else:
                story.append(Paragraph("No vulnerabilities found.", T_GRN))

            if s["users"]:
                story.append(Paragraph(f"Enumerated users: {', '.join(s['users'])}", T_BODY))
            story.append(Spacer(1, 0.3*cm))

    # ── Section 2: WP Tools ─────────────────────────────────────────────────────
    if wp_jobs:
        story.append(Paragraph("2. Security Audit — WP Tools", T_H1))
        for job in wp_jobs:
            tgts = job.get("targets") or [job.get("target", "")]
            story.append(Paragraph(f"Target(s): {', '.join(tgts)}", T_H2))
            for r in job.get("results", []):
                t   = r.get("type", "")
                tgt = r.get("target", "")
                if t == "hardening":
                    fails = [c for c in (r.get("checks") or []) if c.get("status") != "pass"]
                    story.append(Paragraph(
                        f"Hardening Audit ({tgt}) — Grade: {r.get('grade','?')} — {len(fails)} issue(s)", T_BODY))
                    if fails:
                        rows = [["Check", "Severity"]] + [
                            [c.get("desc",""), c.get("severity","")] for c in fails[:15]]
                        story.append(tbl(rows, [PW*0.76, PW*0.24]))
                elif t == "headers":
                    missing = [c for c in (r.get("checks") or []) if c.get("status") != "present"]
                    story.append(Paragraph(
                        f"Security Headers ({tgt}) — Grade: {r.get('grade','?')} — {len(missing)} missing", T_BODY))
                    if missing:
                        rows = [["Header", "Fix"]] + [
                            [c.get("name",""), (c.get("fix","") or "")[:55]] for c in missing[:10]]
                        story.append(tbl(rows, [PW*0.32, PW*0.68]))
                elif t == "xmlrpc" and r.get("enabled"):
                    dangerous = r.get("dangerous") or []
                    story.append(Paragraph(
                        f"XML-RPC ({tgt}) — ENABLED — {r.get('method_count',0)} methods — {len(dangerous)} dangerous",
                        T_RED if dangerous else T_BODY))
                elif t == "rest_users":
                    users = r.get("users") or []
                    if users:
                        rows = [["Username", "Display Name", "ID"]] + [
                            [u.get("slug",""), u.get("name",""), str(u.get("id",""))] for u in users]
                        story.append(Paragraph(f"REST API Users ({tgt}) — {len(users)} exposed", T_RED))
                        story.append(tbl(rows, [PW*0.35, PW*0.45, PW*0.20]))
                elif t == "backup":
                    found = r.get("found") or []
                    if found:
                        rows = [["Path", "Type", "Size"]] + [
                            [f2.get("path",""), f2.get("content_type",""), str(f2.get("size","?"))]
                            for f2 in found]
                        story.append(Paragraph(f"Backup Files ({tgt}) — {len(found)} found", T_RED))
                        story.append(tbl(rows, [PW*0.56, PW*0.30, PW*0.14]))
                elif t == "recon":
                    disc = r.get("discovered") or []
                    story.append(Paragraph(f"Recon ({tgt}) — {len(disc)} URL(s) discovered", T_BODY))
                elif t == "login_finder":
                    found = [f2 for f2 in (r.get("found") or []) if f2.get("is_login")]
                    if found:
                        story.append(Paragraph(
                            f"Login Pages ({tgt}) — {len(found)} found: "
                            + ", ".join(f2.get("url","") for f2 in found[:3]), T_RED))
            story.append(Spacer(1, 0.3*cm))

    # ── Section 3: Exploit Engine ────────────────────────────────────────────────
    if exploit_jobs:
        story.append(Paragraph("3. Exploit Engine", T_H1))
        for job in exploit_jobs:
            tgts    = job.get("targets") or [job.get("target","")]
            results = [r for r in job.get("results",[]) if r.get("type") == "exploit_result"]
            conf    = [r for r in results if r.get("status") == "CONFIRMED"]
            pot     = [r for r in results if r.get("status") == "POTENTIAL"]
            story.append(Paragraph(
                f"Target(s): {', '.join(tgts)} — {len(conf)} confirmed · {len(pot)} potential", T_H2))
            if conf or pot:
                rows = [["Status", "Plugin", "Title", "CVE", "Severity"]]
                for r2 in conf + pot:
                    rows.append([r2.get("status",""), r2.get("plugin",""),
                                 (r2.get("title","") or "")[:40],
                                 r2.get("cve",""), r2.get("severity","")])
                extra = []
                if conf:
                    extra.append(("TEXTCOLOR", (0,1), (0,len(conf)), RED))
                if pot:
                    extra.append(("TEXTCOLOR", (0,len(conf)+1), (0,-1), YEL))
                story.append(tbl(rows, [PW*0.13, PW*0.15, PW*0.42, PW*0.15, PW*0.15], extra))
            else:
                story.append(Paragraph("No exploitable vulnerabilities found.", T_GRN))
            story.append(Spacer(1, 0.3*cm))

    # ── Section 4: BruteForce ───────────────────────────────────────────────────
    if bf_scans:
        story.append(Paragraph("4. Brute Force", T_H1))
        for b in bf_scans:
            if not b.get("target"):
                continue
            creds = b.get("credentials_found") or []
            story.append(Paragraph(
                f"Target: {b['target']} — {len(creds)} credential(s) found",
                T_H2))
            if creds:
                rows = [["Username", "Password"]] + [[c["username"], c["password"]] for c in creds]
                story.append(tbl(rows, [PW*0.5, PW*0.5],
                                 [("TEXTCOLOR", (0,1), (-1,-1), RED),
                                  ("FONTNAME",  (0,1), (-1,-1), "Helvetica-Bold")]))
            else:
                story.append(Paragraph("No credentials found.", T_GRN))
            story.append(Spacer(1, 0.3*cm))

    story.append(hr())
    story.append(Paragraph(
        "Generated by WP-Scan-GUI · For authorized penetration testing only", T_MUT))

    doc.build(story, onFirstPage=_draw_bg, onLaterPages=_draw_bg)
    return buf.getvalue()


def _full_html_report(scans: list, wp_jobs: list, exploit_jobs: list, bf_scans: list) -> str:
    now  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _esc(x): return (str(x) or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

    summaries = [(r, _summary(r["json_data"])) for r in scans if r.get("json_data")]
    total_vulns    = sum(s["vuln_count"] for _, s in summaries)
    total_confirmed = sum(
        sum(1 for r in j.get("results", []) if r.get("status") == "CONFIRMED")
        for j in exploit_jobs
    )
    total_creds    = sum(len(b.get("credentials_found", [])) for b in bf_scans)
    all_targets    = sorted(set(
        [r["target"] for r in scans] +
        [t for j in wp_jobs for t in j.get("targets", [j.get("target","")])] +
        [t for j in exploit_jobs for t in j.get("targets", [j.get("target","")])] +
        [b.get("target","") for b in bf_scans if b.get("target")]
    ))

    if total_confirmed > 0 or total_creds > 0:
        risk, risk_c = "CRITICAL", "#f85149"
    elif total_vulns > 10:
        risk, risk_c = "HIGH",     "#ff7b72"
    elif total_vulns > 0:
        risk, risk_c = "MEDIUM",   "#d29922"
    else:
        risk, risk_c = "LOW",      "#3fb950"

    # ── Section 1: WPScan results ──────────────────────────────────────────────
    def _scan_section(rec, s, idx):
        wp_c = {"insecure":"#f85149","outdated":"#d29922"}.get(s["wp_status"],"#3fb950")
        wp_lbl = {"insecure":"INSECURE","outdated":"OUTDATED"}.get(s["wp_status"],
                  "UP TO DATE" if s["wp_status"]=="latest" else (s["wp_status"] or "UNKNOWN").upper())
        vc   = s["vuln_count"]
        vc_c = "#f85149" if vc > 0 else "#3fb950"

        core_card = f"""<div class="card" style="border-left:4px solid {wp_c};">
          <div class="card-header">
            <span class="status-badge" style="background:{wp_c};">{wp_lbl}</span>
            <span class="title">WordPress {_esc(s["wp_version"])}</span>
            <div class="badges"><span class="badge-plugin">{len(s["wp_vulns"])} core vuln(s)</span></div>
          </div></div>"""

        vuln_cards = "\n".join(_vuln_detail_card(v) for v in s["wp_vulns"])
        vuln_cards += "\n".join(_vuln_detail_card(v, component=p["slug"])
                                for p in s["plugins"] for v in p["vulns"])
        vuln_cards += "\n".join(_vuln_detail_card(v, component=t["slug"])
                                for t in s["themes"] for v in t["vulns"])

        def _plug_status(p):
            return (f'<span class="confirmed-num">{len(p["vulns"])} vuln(s)</span>'
                    if p["vulns"] else '<span class="pass">Clean</span>')

        plugin_rows = "".join(
            f'<tr><td class="url-cell"><code>{_esc(p["slug"])}</code></td><td>{_esc(p["version"])}</td>'
            f'<td>{_plug_status(p)}</td></tr>'
            for p in s["plugins"]
        )
        user_rows = "".join(f'<tr><td class="url-cell">{_esc(u)}</td></tr>' for u in s["users"])
        interesting_html = "".join(
            f'<div class="card" style="border-left:4px solid #388bfd;"><div class="card-header">'
            f'<span class="status-badge" style="background:#388bfd;">FINDING</span>'
            f'<span class="title">{_esc(f.get("to_s", f.get("type","")))}</span>'
            f'</div></div>'
            for f in s["interesting"]
        )

        return f"""<div class="section-block">
  <div class="section-block-header">
    <span class="badge-plugin">#{idx}</span>
    <span class="sbl-url">{_esc(rec["target"])}</span>
    <span class="badge-plugin">{_esc(rec["mode_label"])}</span>
    <span class="badge-plugin">{_esc(rec["started_at"][:19])}</span>
    <span style="color:{vc_c};font-weight:700;">{vc} vuln(s)</span>
  </div>
  <div class="section-block-body">
    <div class="summary-bar" style="margin-bottom:16px;">
      <div class="sb-item {'vuln' if vc>0 else 'ok'}"><div class="num">{vc}</div><div class="lbl">Vulns</div></div>
      <div class="sb-item info"><div class="num">{len(s["plugins"])}</div><div class="lbl">Plugins</div></div>
      <div class="sb-item info"><div class="num">{len(s["themes"])}</div><div class="lbl">Themes</div></div>
      <div class="sb-item info"><div class="num">{len(s["users"])}</div><div class="lbl">Users</div></div>
    </div>
    <h3>WordPress Core</h3>
    {core_card}
    {"<h3>Vulnerabilities</h3>" + vuln_cards if vuln_cards.strip() else ""}
    {"<h3>Plugins</h3><table><thead><tr><th>Slug</th><th>Version</th><th>Status</th></tr></thead><tbody>" + plugin_rows + "</tbody></table>" if s["plugins"] else ""}
    {"<h3>Users</h3><table><thead><tr><th>Username</th></tr></thead><tbody>" + user_rows + "</tbody></table>" if s["users"] else ""}
    {"<h3>Interesting Findings</h3>" + interesting_html if s["interesting"] else ""}
  </div>
</div>"""

    scan_html = "\n".join(_scan_section(r, s, i) for i, (r, s) in enumerate(summaries, 1))

    # ── Section 2: WP Tools ────────────────────────────────────────────────────
    def _wp_tools_section(job):
        results = job.get("results", [])
        tgts    = job.get("targets") or [job.get("target","")]
        started = (job.get("started_at") or "")[:19]

        def _tool_block(r):
            t = r.get("type","")
            tgt = _esc(r.get("target",""))
            if t == "hardening":
                grade_c = {"A":"#3fb950","B":"#3fb950","C":"#d29922","D":"#ff7b72","F":"#f85149"}.get((r.get("grade") or "F")[0],"#8b949e")
                checks = "".join(
                    f'<tr><td>{_esc(c.get("desc",""))}</td>'
                    f'<td class="{"pass" if c.get("status")=="pass" else "fail"}">'
                    f'{"✓ Pass" if c.get("status")=="pass" else "✗ Fail"}</td>'
                    f'<td class="badge-plugin">{_esc(c.get("severity",""))}</td></tr>'
                    for c in (r.get("checks") or [])
                )
                return f"""<div class="section-block" style="margin-bottom:12px;">
  <div class="section-block-header">
    <span class="sbl-url">Hardening Audit — {tgt}</span>
    <span style="color:{grade_c};font-weight:700;font-size:1.4rem;">{r.get("grade","?")}</span>
    <span class="badge-plugin">Score: {r.get("score","?")}/100</span>
  </div>
  <div class="section-block-body">
    <table><thead><tr><th>Check</th><th>Result</th><th>Severity</th></tr></thead><tbody>{checks}</tbody></table>
  </div></div>"""
            elif t == "headers":
                grade_c = {"A":"#3fb950","B":"#3fb950","C":"#d29922","D":"#ff7b72","F":"#f85149"}.get((r.get("grade") or "F")[0],"#8b949e")
                rows = "".join(
                    f'<tr><td>{_esc(c.get("name",""))}</td>'
                    f'<td class="{"pass" if c.get("status")=="present" else "fail"}">'
                    f'{"✓ Present" if c.get("status")=="present" else "✗ Missing"}</td>'
                    f'<td style="font-size:.78rem;color:#8b949e;">{_esc((c.get("value") or "")[:60])}</td>'
                    f'<td style="font-size:.75rem;color:#d29922;">{_esc(c.get("fix",""))}</td></tr>'
                    for c in (r.get("checks") or [])
                )
                return f"""<div class="section-block" style="margin-bottom:12px;">
  <div class="section-block-header">
    <span class="sbl-url">Security Headers — {tgt}</span>
    <span style="color:{grade_c};font-weight:700;font-size:1.4rem;">{r.get("grade","?")}</span>
    <span class="badge-plugin">Score: {r.get("score","?")}/100</span>
  </div>
  <div class="section-block-body">
    <table><thead><tr><th>Header</th><th>Status</th><th>Value</th><th>Fix</th></tr></thead><tbody>{rows}</tbody></table>
  </div></div>"""
            elif t == "xmlrpc":
                status_c = "#f85149" if r.get("enabled") else "#3fb950"
                dangerous = r.get("dangerous") or []
                methods_html = (
                    "<div class='vd-body'><div class='vd-row'><span class='vd-label'>Dangerous:</span>"
                    + " ".join(f'<span class="badge-sev" style="color:#f85149;border-color:#f85149;">{_esc(m)}</span>' for m in dangerous[:10])
                    + "</div></div>"
                ) if dangerous else ""
                return f"""<div class="card" style="border-left:4px solid {status_c};">
  <div class="card-header">
    <span class="status-badge" style="background:{status_c};">{"ENABLED" if r.get("enabled") else "DISABLED"}</span>
    <span class="title">XML-RPC — {tgt}</span>
    <div class="badges"><span class="badge-plugin">{r.get("method_count",0)} methods</span></div>
  </div>{methods_html}</div>"""
            elif t == "rest_users":
                users = r.get("users") or []
                rows = "".join(
                    f'<tr><td class="url-cell">{_esc(u.get("slug",""))}</td>'
                    f'<td>{_esc(u.get("name",""))}</td>'
                    f'<td style="text-align:center">{u.get("id","")}</td></tr>'
                    for u in users
                )
                return f"""<div class="section-block" style="margin-bottom:12px;">
  <div class="section-block-header">
    <span class="sbl-url">REST API Users — {tgt}</span>
    <span class="{'badge-sev\" style=\"color:#f85149;border-color:#f85149;' if users else 'badge-plugin'}">{len(users)} user(s) exposed</span>
  </div>
  {"<div class='section-block-body'><table><thead><tr><th>Username</th><th>Name</th><th>ID</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if users else ""}</div>"""
            elif t == "backup":
                found = r.get("found") or []
                rows = "".join(
                    f'<tr><td class="url-cell">{_esc(f2.get("path",""))}</td>'
                    f'<td>{_esc(f2.get("content_type",""))}</td>'
                    f'<td>{_esc(str(f2.get("size","?")))}</td></tr>'
                    for f2 in found
                )
                c = "#f85149" if found else "#3fb950"
                return f"""<div class="card" style="border-left:4px solid {c};">
  <div class="card-header">
    <span class="status-badge" style="background:{c};">{"FOUND" if found else "CLEAN"}</span>
    <span class="title">Backup Files — {tgt}</span>
    <div class="badges"><span class="badge-plugin">{len(found)} file(s)</span><span class="badge-plugin">{r.get("checked",0)} checked</span></div>
  </div>
  {"<div class='vd-body'><table><thead><tr><th>Path</th><th>Type</th><th>Size</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if found else ""}</div>"""
            elif t == "recon":
                disc = r.get("discovered") or []
                rows = "".join(
                    f'<tr><td class="badge-plugin">{_esc(d.get("type",""))}</td>'
                    f'<td><a href="{_esc(d.get("url",""))}" target="_blank" class="vd-link">{_esc(d.get("url",""))}</a></td>'
                    f'<td style="font-size:.75rem;color:#8b949e;">{_esc(d.get("source",""))}</td></tr>'
                    for d in disc
                )
                return f"""<div class="section-block" style="margin-bottom:12px;">
  <div class="section-block-header">
    <span class="sbl-url">Recon — {tgt}</span>
    <span class="badge-plugin">{len(disc)} URL(s) discovered</span>
  </div>
  {"<div class='section-block-body'><table><thead><tr><th>Type</th><th>URL</th><th>Source</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if disc else ""}</div>"""
            elif t == "login_finder":
                found = [f2 for f2 in (r.get("found") or []) if f2.get("is_login")]
                rows = "".join(
                    f'<tr><td><a href="{_esc(f2.get("url",""))}" target="_blank" class="vd-link">{_esc(f2.get("url",""))}</a></td>'
                    f'<td style="text-align:center">{f2.get("status","")}</td></tr>'
                    for f2 in found
                )
                c = "#f85149" if found else "#3fb950"
                return f"""<div class="card" style="border-left:4px solid {c};">
  <div class="card-header">
    <span class="status-badge" style="background:{c};">{"FOUND" if found else "NOT FOUND"}</span>
    <span class="title">Login Pages — {tgt}</span>
    <div class="badges"><span class="badge-plugin">{len(found)} found</span><span class="badge-plugin">{r.get("checked",0)} checked</span></div>
  </div>
  {"<div class='vd-body'><table><thead><tr><th>URL</th><th>Status</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if found else ""}</div>"""
            elif t == "cookies":
                grade_c = {"A":"#3fb950","B":"#3fb950","C":"#d29922","D":"#ff7b72","F":"#f85149"}.get((r.get("grade") or "F")[0],"#8b949e")
                checks = r.get("checks") or []
                fail_cookies = [c2 for c2 in checks if c2.get("status") == "FAIL"]
                rows = ""
                for c2 in checks:
                    flags = "".join(
                        f'<span style="color:{"#3fb950" if ok else "#f85149"};margin-right:4px;">{"✓" if ok else "✗"} {lbl}</span>'
                        for lbl, ok in [("Secure", c2.get("secure")), ("HttpOnly", c2.get("httponly")),
                                        (f'SameSite', c2.get("samesite") and c2.get("samesite") != "—")]
                    )
                    rows += (f'<tr><td class="url-cell">{_esc(c2.get("name",""))}</td>'
                             f'<td class="{"fail" if c2.get("status")=="FAIL" else "pass"}">'
                             f'{"✗ FAIL" if c2.get("status")=="FAIL" else "✓ OK"}</td>'
                             f'<td style="font-size:.8rem;">{flags}</td></tr>')
                return f"""<div class="section-block" style="margin-bottom:12px;">
  <div class="section-block-header">
    <span class="sbl-url">Cookie Security — {tgt}</span>
    <span style="color:{grade_c};font-weight:700;font-size:1.4rem;">{r.get("grade","?")}</span>
    <span class="badge-plugin">Score: {r.get("score","?")}/100</span>
    <span class="{'badge-sev\" style=\"color:#f85149;border-color:#f85149;' if fail_cookies else 'badge-plugin'}">{len(fail_cookies)} cookie(k) flag nélkül</span>
  </div>
  {"<div class='section-block-body'><table><thead><tr><th>Cookie</th><th>Status</th><th>Flags</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if checks else ""}</div>"""
            return ""

        tool_blocks = "\n".join(_tool_block(r) for r in results if _tool_block(r))
        return f"""<div class="section-block">
  <div class="section-block-header">
    <span class="sbl-url">{_esc(", ".join(tgts))}</span>
    <span class="badge-plugin">{started}</span>
    <span class="badge-plugin">{len(results)} tool result(s)</span>
  </div>
  <div class="section-block-body">{tool_blocks or "<p style='color:#8b949e;'>No results.</p>"}</div>
</div>"""

    wp_html = "\n".join(_wp_tools_section(j) for j in wp_jobs) if wp_jobs else \
              "<p style='color:#8b949e;'>No WP Tools audits performed.</p>"

    # ── Section 3: Exploit Engine ──────────────────────────────────────────────
    def _exploit_section(job):
        results = [r for r in job.get("results",[]) if r.get("type")=="exploit_result"]
        confirmed = [r for r in results if r.get("status")=="CONFIRMED"]
        potential = [r for r in results if r.get("status")=="POTENTIAL"]
        tgts = job.get("targets") or [job.get("target","")]
        started = (job.get("started_at") or "")[:19]
        STATUS_COLOR = {"CONFIRMED":"#da3633","POTENTIAL":"#d29922","NOT_EXPLOITABLE":"#3fb950","ERROR":"#8b949e"}
        SEV_COLOR    = {"CRITICAL":"#f85149","HIGH":"#ff7b72","MEDIUM":"#d29922","LOW":"#3fb950","INFO":"#8b949e"}
        STATUS_LABEL = {"CONFIRMED":"CONFIRMED","POTENTIAL":"POTENTIAL","NOT_EXPLOITABLE":"NOT EXPLOITABLE","ERROR":"ERROR"}

        def _ecard(r):
            st  = r.get("status","")
            sc  = STATUS_COLOR.get(st,"#8b949e")
            sev = r.get("severity","")
            sevc= SEV_COLOR.get(sev,"#8b949e")
            cve = _esc(r.get("cve",""))
            nvd = f'<a href="https://nvd.nist.gov/vuln/detail/{cve}" target="_blank" class="badge-cve">{cve}</a>' if cve else ""
            ev  = _esc(r.get("evidence",""))
            fix = _esc(r.get("fix",""))
            body = ""
            if ev:   body += f'<div class="vd-row"><span class="vd-label">Evidence:</span><code style="word-break:break-all">{ev}</code></div>'
            if fix:  body += f'<div class="vd-row"><span class="vd-label">Fix:</span><span class="vd-val">{fix}</span></div>'
            return f"""<div class="card" style="border-left:4px solid {sc};">
  <div class="card-header">
    <span class="status-badge" style="background:{sc};">{STATUS_LABEL.get(st,st)}</span>
    <span class="title">{_esc(r.get("title",""))}</span>
    <div class="badges">{nvd}
      {f'<span class="badge-plugin">{_esc(r.get("plugin",""))}</span>' if r.get("plugin") else ""}
      {f'<span class="badge-sev" style="color:{sevc};border-color:{sevc};">{sev}</span>' if sev else ""}
    </div>
  </div>{"<div class='vd-body'>" + body + "</div>" if body else ""}</div>"""

        cards = "\n".join(_ecard(r) for r in results)
        hdr_c = "#f85149" if confirmed else ("#d29922" if potential else "#3fb950")
        return f"""<div class="section-block">
  <div class="section-block-header">
    <span class="sbl-url">{_esc(", ".join(tgts))}</span>
    <span class="badge-plugin">{started}</span>
    <span style="color:{hdr_c};font-weight:700;">{len(confirmed)} confirmed · {len(potential)} potential</span>
  </div>
  <div class="section-block-body">
    <div class="summary-bar" style="margin-bottom:16px;">
      <div class="sb-item vuln"><div class="num">{len(confirmed)}</div><div class="lbl">Confirmed</div></div>
      <div class="sb-item warn"><div class="num">{len(potential)}</div><div class="lbl">Potential</div></div>
      <div class="sb-item ok"><div class="num">{sum(1 for r in results if r.get("status")=="NOT_EXPLOITABLE")}</div><div class="lbl">Not Exploitable</div></div>
    </div>
    {cards or "<p style='color:#8b949e;'>No exploit results.</p>"}
  </div>
</div>"""

    exploit_html = "\n".join(_exploit_section(j) for j in exploit_jobs) if exploit_jobs else \
                   "<p style='color:#8b949e;'>No exploit engine runs performed.</p>"

    # ── Section 4: Brute Force ─────────────────────────────────────────────────
    def _bf_section(b):
        creds = b.get("credentials_found") or []
        c = "#f85149" if creds else "#3fb950"
        rows = "".join(
            f'<tr><td class="url-cell">{_esc(cr["username"])}</td><td>{_esc(cr["password"])}</td></tr>'
            for cr in creds
        )
        return f"""<div class="card" style="border-left:4px solid {c};">
  <div class="card-header">
    <span class="status-badge" style="background:{c};">{"CREDENTIALS FOUND" if creds else "NO MATCH"}</span>
    <span class="title">{_esc(b.get("target",""))}</span>
    <div class="badges">
      <span class="badge-plugin">{(b.get("started_at") or "")[:19]}</span>
      <span class="badge-plugin">{len(creds)} credential(s)</span>
    </div>
  </div>
  {"<div class='vd-body'><table><thead><tr><th>Username</th><th>Password</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if creds else ""}
</div>"""

    bf_html = "\n".join(_bf_section(b) for b in bf_scans if b.get("target")) if bf_scans else \
              "<p style='color:#8b949e;'>No brute force scans performed.</p>"

    # ── Assemble ───────────────────────────────────────────────────────────────
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WP-Scan-GUI — Full Assessment Report</title>
<style>{_report_css()}</style>
</head>
<body>
<h1>WP-Scan-<span style="color:#79c0ff;">GUI</span> — Full Assessment Report</h1>
<p class="meta"><b>Generated:</b> {now} &nbsp;|&nbsp; <b>Author:</b> Mocsári Richárd · MRX</p>
<p class="meta"><b>Targets:</b> {_esc(", ".join(all_targets)) if all_targets else "—"}</p>
<hr>

<div class="summary-bar">
  <div class="sb-item {'vuln' if total_vulns>0 else 'ok'}"><div class="num">{total_vulns}</div><div class="lbl">Total Vulnerabilities</div></div>
  <div class="sb-item {'vuln' if total_confirmed>0 else 'ok'}"><div class="num">{total_confirmed}</div><div class="lbl">Confirmed Exploits</div></div>
  <div class="sb-item {'vuln' if total_creds>0 else 'ok'}"><div class="num">{total_creds}</div><div class="lbl">Credentials Found</div></div>
  <div class="sb-item info"><div class="num">{len(scans)}</div><div class="lbl">WPScan Runs</div></div>
  <div class="sb-item info"><div class="num">{len(wp_jobs)}</div><div class="lbl">WP Tool Audits</div></div>
  <div class="sb-item info"><div class="num">{len(exploit_jobs)}</div><div class="lbl">Exploit Runs</div></div>
</div>

<div class="card" style="border-left:4px solid {risk_c}; margin-bottom:28px;">
  <div class="card-header">
    <span class="status-badge" style="background:{risk_c};">OVERALL RISK</span>
    <span class="title" style="color:{risk_c}; font-size:1.1rem;">{risk}</span>
    <div class="badges">
      {"<span class='badge-sev' style='color:#f85149;border-color:#f85149;'>"+str(total_confirmed)+" confirmed exploit(s)</span>" if total_confirmed else ""}
      {"<span class='badge-sev' style='color:#f85149;border-color:#f85149;'>"+str(total_creds)+" credential(s) found</span>" if total_creds else ""}
      {"<span class='badge-sev' style='color:#d29922;border-color:#d29922;'>"+str(total_vulns)+" vulnerability(s)</span>" if total_vulns else ""}
    </div>
  </div>
</div>

<h2>1. WordPress Vulnerability Scans ({len(scans)})</h2>
{scan_html or "<p style='color:#8b949e;'>No WPScan results.</p>"}

<h2>2. Security Audit — WP Tools ({len(wp_jobs)})</h2>
{wp_html}

<h2>3. Exploit Engine ({len(exploit_jobs)})</h2>
{exploit_html}

<h2>4. Brute Force ({len(bf_scans)})</h2>
{bf_html}

<footer>
  Generated by <b>WP-Scan-GUI</b> · For authorized penetration testing only ·
  CVE links: <a href="https://nvd.nist.gov/" style="color:#58a6ff;">NVD / NIST</a>
</footer>
</body></html>"""


# ── WP Extra Tools ─────────────────────────────────────────────────────────────

_wp_jobs      = {}   # job_id -> {stop_event, status, target, results}
_exploit_jobs = {}   # job_id -> {stop_event, target, results}


def _wp_emit(job_id):
    """Return an emit helper bound to this job's socket events."""
    def _emit(kind, payload):
        if kind == "line":
            socketio.emit("wp_line", {"id": job_id, "line": payload})
            auto_id = _wp_jobs.get(job_id, {}).get("auto_mirror")
            if auto_id:
                socketio.emit("auto_line", {"id": auto_id, "line": payload})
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
    rec["status"] = final
    rec["completed_at"] = datetime.now().isoformat()
    socketio.emit("wp_status", {"id": job_id, "tool": "all",
                                "label": "All tools", "status": final})
    socketio.emit("wp_line", {"id": job_id, "line": "\n[✓] WP Tools scan complete"})
    _save_wp_job(job_id)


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
    _wp_jobs[job_id] = {
        "id": job_id, "targets": targets, "target": targets[0],
        "started_at": datetime.now().isoformat(), "completed_at": None,
        "stop_event": threading.Event(), "status": "running", "results": [],
    }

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
    _wp_jobs[job_id] = {
        "id": job_id, "targets": targets, "target": targets[0],
        "started_at": datetime.now().isoformat(), "completed_at": None,
        "stop_event": threading.Event(), "status": "running", "results": [],
    }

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


def _get_wp_job(job_id):
    """Return WP job rec from memory, loading from disk if needed."""
    if job_id in _wp_jobs:
        return _wp_jobs[job_id]
    path = os.path.join(REPORTS_DIR, f"wp_{job_id}.json")
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                rec = json.load(f)
            rec["stop_event"] = threading.Event()
            _wp_jobs[job_id] = rec
            return rec
        except Exception:
            pass
    return None


@app.route("/api/wp/report/<job_id>/html", methods=["GET"])
def wp_report_html(job_id):
    rec = _get_wp_job(job_id)
    if not rec:
        return jsonify({"error": "Job not found"}), 404
    html = _wp_html_report(
        rec.get("targets") or [rec.get("target", "—")],
        rec.get("results", []),
        rec.get("started_at", ""),
        rec.get("completed_at", ""),
    )
    return send_file(BytesIO(html.encode("utf-8")), mimetype="text/html",
                     as_attachment=True, download_name=f"wp-tools-{job_id}.html")


@app.route("/api/wp/report/<job_id>/pdf", methods=["GET"])
def wp_report_pdf(job_id):
    rec = _get_wp_job(job_id)
    if not rec:
        return jsonify({"error": "Job not found"}), 404
    pdf_bytes = _wp_pdf_report(rec.get("target", "—"), rec.get("results", []))
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"wp-tools-{job_id}.pdf",
    )


def _wp_html_report(targets: list, results: list, started_at: str, completed_at: str) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _esc(x): return (str(x) or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

    targets_str = _esc(", ".join(targets))

    GRADE_C = {"A":"#3fb950","B":"#3fb950","C":"#d29922","D":"#ff7b72","F":"#f85149"}

    def _hardening_block(r):
        gc = GRADE_C.get((r.get("grade") or "F")[0], "#8b949e")
        checks = r.get("checks") or []
        passed = sum(1 for c in checks if c.get("status") == "PASS")
        rows = ""
        for c in checks:
            is_fail = c.get("status") == "FAIL"
            sev_color = {"CRITICAL":"#f85149","HIGH":"#ff7b72","MEDIUM":"#d29922","LOW":"#3fb950","INFO":"#8b949e"}.get(c.get("severity",""), "#8b949e")
            rows += (
                f'<tr>'
                f'<td>{_esc(c.get("desc",""))}</td>'
                f'<td class="{"fail" if is_fail else "pass"}">'
                f'{"✗ FAIL" if is_fail else "✓ PASS"}</td>'
                f'<td><span style="color:{sev_color};font-weight:700;font-size:.78rem;">{_esc(c.get("severity",""))}</span></td>'
                f'<td style="font-size:.75rem;color:#8b949e;">{_esc(str(c.get("http","")))}</td>'
                f'</tr>'
            )
            if is_fail:
                detail_parts = []
                if c.get("url"):
                    detail_parts.append(f'<b>URL:</b> <span style="color:#79c0ff;">{_esc(c["url"])}</span>')
                if c.get("impact"):
                    detail_parts.append(f'<b>Kockázat:</b> {_esc(c["impact"])}')
                if c.get("detail"):
                    detail_parts.append(f'<b>Részlet:</b> {_esc(c["detail"])}')
                if c.get("evidence"):
                    detail_parts.append(f'<b>Bizonyíték:</b> <code style="font-size:.72rem;color:#e6b450;">{_esc(c["evidence"][:300])}</code>')
                if c.get("fix"):
                    detail_parts.append(f'<b>Javítás:</b> <code style="font-size:.72rem;color:#3fb950;">{_esc(c["fix"])}</code>')
                rows += (
                    f'<tr style="background:#1a1f2b;">'
                    f'<td colspan="4" style="padding:6px 12px 8px 20px;font-size:.78rem;color:#c9d1d9;line-height:1.6;">'
                    + " &nbsp;·&nbsp; ".join(detail_parts) +
                    f'</td></tr>'
                )
        return f"""<div class="section-block">
  <div class="section-block-header">
    <span class="sbl-url">Hardening Audit — {_esc(r.get("target",""))}</span>
    <span style="color:{gc};font-weight:900;font-size:1.6rem;padding:0 8px;">{r.get("grade","?")}</span>
    <span class="badge-plugin">Score: {r.get("score","?")}/100</span>
    <span class="badge-plugin">{passed}/{len(checks)} passed</span>
  </div>
  <div class="section-block-body">
    <table><thead><tr><th>Check</th><th>Result</th><th>Severity</th><th>HTTP</th></tr></thead>
    <tbody>{rows}</tbody></table>
  </div>
</div>"""

    def _headers_block(r):
        gc = GRADE_C.get((r.get("grade") or "F")[0], "#8b949e")
        checks = r.get("checks") or []
        present = sum(1 for c in checks if c.get("status") == "PASS")
        url_str = _esc(r.get("url") or r.get("target") or "")
        rows = ""
        for c in checks:
            st = c.get("status", "")
            is_fail = st == "FAIL"
            is_warn = st == "WARN"
            td_cls  = "fail" if is_fail else ("warn-c" if is_warn else "pass")
            st_txt  = "✗ Missing" if is_fail else ("⚠ Exposed" if is_warn else "✓ Present")
            rows += (
                f'<tr>'
                f'<td class="url-cell">{_esc(c.get("name",""))}</td>'
                f'<td class="{td_cls}">{st_txt}</td>'
                f'<td style="font-size:.76rem;color:#8b949e;word-break:break-all;">{_esc((c.get("value") or "")[:80])}</td>'
                f'<td style="font-size:.74rem;color:#d29922;">{_esc(c.get("fix",""))}</td>'
                f'</tr>'
            )
            if is_fail or is_warn:
                detail_parts = []
                if c.get("impact"):
                    detail_parts.append(f'<b>Kockázat:</b> {_esc(c["impact"])}')
                if c.get("evidence"):
                    detail_parts.append(f'<b>Bizonyíték:</b> <code style="font-size:.7rem;color:#e6b450;">{_esc(c["evidence"][:250])}</code>')
                if c.get("reference"):
                    detail_parts.append(f'<b>Ref:</b> <a href="{_esc(c["reference"])}" target="_blank" style="color:#79c0ff;">{_esc(c["reference"])}</a>')
                if detail_parts:
                    rows += (
                        f'<tr style="background:#1a1f2b;">'
                        f'<td colspan="4" style="padding:5px 12px 7px 20px;font-size:.78rem;color:#c9d1d9;line-height:1.6;">'
                        + " &nbsp;·&nbsp; ".join(detail_parts) +
                        f'</td></tr>'
                    )
        return f"""<div class="section-block">
  <div class="section-block-header">
    <span class="sbl-url">Security Headers — {url_str}</span>
    <span style="color:{gc};font-weight:900;font-size:1.6rem;padding:0 8px;">{r.get("grade","?")}</span>
    <span class="badge-plugin">Score: {r.get("score","?")}/100</span>
    <span class="badge-plugin">{present}/{len(checks)} OK</span>
  </div>
  <div class="section-block-body">
    <table><thead><tr><th>Header</th><th>Status</th><th>Value / Szerver adat</th><th>Javítás</th></tr></thead>
    <tbody>{rows}</tbody></table>
  </div>
</div>"""

    def _xmlrpc_block(r):
        enabled = r.get("enabled", False)
        c = "#f85149" if enabled else "#3fb950"
        dangerous = r.get("dangerous") or []
        methods = r.get("methods") or []
        danger_html = "".join(
            f'<span class="badge-sev" style="color:#f85149;border-color:#f85149;">{_esc(m)}</span> '
            for m in dangerous
        )
        all_methods_html = ""
        if methods:
            all_methods_html = (
                '<div class="vd-body"><div class="vd-row"><span class="vd-label">All methods:</span>'
                + '<span style="font-size:.76rem;color:#8b949e;">' + ", ".join(_esc(m) for m in methods[:30]) + '</span>'
                + '</div></div>'
            )
        return f"""<div class="card" style="border-left:4px solid {c};">
  <div class="card-header">
    <span class="status-badge" style="background:{c};">{"ENABLED" if enabled else "DISABLED"}</span>
    <span class="title">XML-RPC — {_esc(r.get("target",""))}</span>
    <div class="badges">
      <span class="badge-plugin">{r.get("method_count",0)} methods</span>
      {f'<span class="badge-sev" style="color:#f85149;border-color:#f85149;">{len(dangerous)} dangerous</span>' if dangerous else ""}
    </div>
  </div>
  {f'<div class="vd-body"><div class="vd-row"><span class="vd-label">Dangerous:</span>{danger_html}</div></div>' if dangerous else ""}
  {all_methods_html}
</div>"""

    def _rest_users_block(r):
        users = r.get("users") or []
        c = "#f85149" if users else "#3fb950"
        rows = "".join(
            f'<tr><td style="text-align:center">{u.get("id","")}</td>'
            f'<td class="url-cell">{_esc(u.get("slug",""))}</td>'
            f'<td>{_esc(u.get("name",""))}</td>'
            f'<td><a href="{_esc(u.get("link",""))}" target="_blank" class="vd-link">{_esc(u.get("link",""))}</a></td></tr>'
            for u in users
        )
        return f"""<div class="card" style="border-left:4px solid {c};">
  <div class="card-header">
    <span class="status-badge" style="background:{c};">{"EXPOSED" if users else "CLEAN"}</span>
    <span class="title">REST API Users — {_esc(r.get("target",""))}</span>
    <div class="badges"><span class="badge-plugin">{len(users)} user(s) found</span></div>
  </div>
  {"<div class='vd-body'><table><thead><tr><th>ID</th><th>Username</th><th>Display Name</th><th>Link</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if users else ""}
</div>"""

    def _backup_block(r):
        found = r.get("found") or []
        c = "#f85149" if found else "#3fb950"
        rows = "".join(
            f'<tr><td class="url-cell">{_esc(f.get("path",""))}</td>'
            f'<td>{_esc(f.get("content_type",""))}</td>'
            f'<td style="text-align:right">{_esc(str(f.get("size","?")))}</td></tr>'
            for f in found
        )
        return f"""<div class="card" style="border-left:4px solid {c};">
  <div class="card-header">
    <span class="status-badge" style="background:{c};">{"FOUND" if found else "CLEAN"}</span>
    <span class="title">Backup Files — {_esc(r.get("target",""))}</span>
    <div class="badges">
      <span class="badge-plugin">{len(found)} file(s) found</span>
      <span class="badge-plugin">{r.get("checked",0)} paths checked</span>
    </div>
  </div>
  {"<div class='vd-body'><table><thead><tr><th>Path</th><th>Content-Type</th><th>Size</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if found else ""}
</div>"""

    def _recon_block(r):
        disc = r.get("discovered") or []
        rows = "".join(
            f'<tr><td><span class="badge-plugin">{_esc(d.get("type",""))}</span></td>'
            f'<td><a href="{_esc(d.get("url",""))}" target="_blank" class="vd-link">{_esc(d.get("url",""))}</a></td>'
            f'<td style="font-size:.75rem;color:#8b949e;">{_esc(d.get("source",""))}</td></tr>'
            for d in disc
        )
        return f"""<div class="section-block">
  <div class="section-block-header">
    <span class="sbl-url">Sitemap / Recon — {_esc(r.get("target",""))}</span>
    <span class="badge-plugin">{len(disc)} URL(s) discovered</span>
  </div>
  {"<div class='section-block-body'><table><thead><tr><th>Type</th><th>URL</th><th>Source</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if disc else "<div class='section-block-body'><p style='color:#8b949e;'>Nothing discovered.</p></div>"}
</div>"""

    def _login_block(r):
        found = [f for f in (r.get("found") or []) if f.get("is_login")]
        c = "#f85149" if found else "#3fb950"
        rows = "".join(
            f'<tr><td><a href="{_esc(f.get("url",""))}" target="_blank" class="vd-link">{_esc(f.get("url",""))}</a></td>'
            f'<td style="text-align:center">{f.get("status","")}</td></tr>'
            for f in found
        )
        return f"""<div class="card" style="border-left:4px solid {c};">
  <div class="card-header">
    <span class="status-badge" style="background:{c};">{"FOUND" if found else "NOT FOUND"}</span>
    <span class="title">Login Page Finder — {_esc(r.get("target",""))}</span>
    <div class="badges">
      <span class="badge-plugin">{len(found)} login page(s)</span>
      <span class="badge-plugin">{r.get("checked",0)} paths checked</span>
    </div>
  </div>
  {"<div class='vd-body'><table><thead><tr><th>URL</th><th>Status</th></tr></thead><tbody>" + rows + "</tbody></table></div>" if found else ""}
</div>"""

    def _cookies_block(r):
        gc = GRADE_C.get((r.get("grade") or "F")[0], "#8b949e")
        checks = r.get("checks") or []
        note = r.get("note", "")
        passed = sum(1 for c in checks if c.get("status") == "PASS")
        url_str = _esc(r.get("url") or r.get("target") or "")
        rows = ""
        for c in checks:
            is_fail = c.get("status") == "FAIL"
            flag_cells = "".join(
                f'<span style="color:{"#3fb950" if ok else "#f85149"};font-weight:700;margin-right:6px;">'
                f'{"✓" if ok else "✗"} {lbl}</span>'
                for lbl, ok in [("Secure", c.get("secure")), ("HttpOnly", c.get("httponly")),
                                 (f'SameSite={c.get("samesite","—")}', c.get("samesite") and c.get("samesite") != "—")]
            )
            rows += (
                f'<tr>'
                f'<td class="url-cell">{_esc(c.get("name",""))}</td>'
                f'<td class="{"fail" if is_fail else "pass"}">{"✗ FAIL" if is_fail else "✓ OK"}</td>'
                f'<td style="font-size:.8rem;">{flag_cells}</td>'
                f'</tr>'
            )
            if is_fail:
                for iss in (c.get("issues") or []):
                    sev_c = {"HIGH": "#f85149", "MEDIUM": "#d29922", "LOW": "#3fb950"}.get(iss.get("severity",""), "#8b949e")
                    rows += (
                        f'<tr style="background:#1a1f2b;">'
                        f'<td colspan="3" style="padding:5px 12px 7px 22px;font-size:.78rem;color:#c9d1d9;line-height:1.6;">'
                        f'<span style="color:{sev_c};font-weight:700;">[{iss.get("severity","")}] Hiányzó flag: {_esc(iss.get("flag",""))}</span>'
                        f' &nbsp;·&nbsp; <b>Kockázat:</b> {_esc(iss.get("impact",""))}'
                        f' &nbsp;·&nbsp; <b>Javítás:</b> <code style="color:#3fb950;font-size:.72rem;">{_esc(iss.get("fix",""))}</code>'
                        f'</td></tr>'
                    )
                if c.get("evidence"):
                    rows += (
                        f'<tr style="background:#161b22;">'
                        f'<td colspan="3" style="padding:3px 12px 5px 22px;font-size:.72rem;color:#e6b450;">'
                        f'<b>Bizonyíték:</b> <code>{_esc(c["evidence"][:300])}</code>'
                        f'</td></tr>'
                    )
        body = (
            f"<div class='section-block-body'><table><thead><tr><th>Cookie neve</th><th>Status</th><th>Flags</th></tr></thead><tbody>{rows}</tbody></table></div>"
            if checks else
            f"<div class='section-block-body'><p style='color:#8b949e;'>{_esc(note or 'Nem található Set-Cookie fejléc a főoldalon.')}</p></div>"
        )
        return f"""<div class="section-block">
  <div class="section-block-header">
    <span class="sbl-url">Cookie Security — {url_str}</span>
    <span style="color:{gc};font-weight:900;font-size:1.6rem;padding:0 8px;">{r.get("grade","?")}</span>
    <span class="badge-plugin">Score: {r.get("score","?")}/100</span>
    <span class="badge-plugin">{passed}/{len(checks)} OK</span>
  </div>
  {body}
</div>"""

    RENDERERS = {
        "hardening":    _hardening_block,
        "headers":      _headers_block,
        "cookies":      _cookies_block,
        "xmlrpc":       _xmlrpc_block,
        "rest_users":   _rest_users_block,
        "backup":       _backup_block,
        "recon":        _recon_block,
        "login_finder": _login_block,
    }

    # Summary stats
    hard_r = next((r for r in results if r.get("type") == "hardening"), None)
    head_r = next((r for r in results if r.get("type") == "headers"), None)
    xml_r  = next((r for r in results if r.get("type") == "xmlrpc"), None)
    ru_r   = next((r for r in results if r.get("type") == "rest_users"), None)
    bk_r   = next((r for r in results if r.get("type") == "backup"), None)
    lf_r   = next((r for r in results if r.get("type") == "login_finder"), None)

    hard_grade = hard_r.get("grade","—") if hard_r else "—"
    head_grade = head_r.get("grade","—") if head_r else "—"
    xml_status = ("ENABLED" if xml_r.get("enabled") else "DISABLED") if xml_r else "—"
    xml_c      = "#f85149" if (xml_r and xml_r.get("enabled")) else "#3fb950"
    users_exp  = len(ru_r.get("users") or []) if ru_r else 0
    backups    = len(bk_r.get("found") or []) if bk_r else 0
    logins     = len([f for f in (lf_r.get("found") or []) if f.get("is_login")]) if lf_r else 0

    gc_h = GRADE_C.get((hard_grade or "F")[0], "#8b949e")
    gc_hd = GRADE_C.get((head_grade or "F")[0], "#8b949e")

    blocks_html = "\n".join(
        RENDERERS[r.get("type", "")](r)
        for r in results
        if r.get("type") in RENDERERS
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WP-Scan-GUI — WP Tools Report</title>
<style>{_report_css()}</style>
</head>
<body>
<h1>WP-Scan-<span style="color:#79c0ff;">GUI</span> — WP Tools Report</h1>
<p class="meta"><b>Generated:</b> {now} &nbsp;|&nbsp; <b>Author:</b> Mocsári Richárd · MRX</p>
<p class="meta">
  <b>Target(s):</b> {targets_str} &nbsp;|&nbsp;
  <b>Started:</b> {_esc(started_at[:19])} &nbsp;|&nbsp;
  <b>Completed:</b> {_esc((completed_at or "")[:19])}
</p>
<hr>

<div class="summary-bar">
  <div class="sb-item" style="border-color:{gc_h};">
    <div class="num" style="color:{gc_h};">{hard_grade}</div>
    <div class="lbl">Hardening Grade</div>
  </div>
  <div class="sb-item" style="border-color:{gc_hd};">
    <div class="num" style="color:{gc_hd};">{head_grade}</div>
    <div class="lbl">Headers Grade</div>
  </div>
  <div class="sb-item" style="border-color:{xml_c};">
    <div class="num" style="color:{xml_c};font-size:1.1rem;padding-top:4px;">{xml_status}</div>
    <div class="lbl">XML-RPC</div>
  </div>
  <div class="sb-item {'vuln' if users_exp > 0 else 'ok'}">
    <div class="num">{users_exp}</div>
    <div class="lbl">REST Users</div>
  </div>
  <div class="sb-item {'vuln' if backups > 0 else 'ok'}">
    <div class="num">{backups}</div>
    <div class="lbl">Backups Found</div>
  </div>
  <div class="sb-item {'vuln' if logins > 0 else 'ok'}">
    <div class="num">{logins}</div>
    <div class="lbl">Login Pages</div>
  </div>
</div>

{blocks_html or "<p style='color:#8b949e;'>No tool results available.</p>"}

<footer>
  Generated by <b>WP-Scan-GUI</b> · For authorized penetration testing only
</footer>
</body></html>"""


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
    story.append(Paragraph("WP-Scan-GUI — WP Tools Report", title_s))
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
                if chk.get("status") == "PASS":
                    story.append(Paragraph(f'✓ {name}', ok_s))
                elif chk.get("status") == "WARN":
                    story.append(Paragraph(f'<font color="{sc_c}">⚠ [{sev}] {name}</font>', warn_s))
                    if chk.get("value"):
                        story.append(Paragraph(f'  Érték: {chk["value"][:120]}', code_s))
                    if chk.get("impact"):
                        story.append(Paragraph(f'  Kockázat: {chk["impact"]}', warn_s))
                    if chk.get("fix"):
                        story.append(Paragraph(f'  Javítás: {chk["fix"]}', code_s))
                else:
                    story.append(Paragraph(f'<font color="{sc_c}">✗ [{sev}] {name}</font>', fail_s))
                    if chk.get("url"):
                        story.append(Paragraph(f'  URL: {chk["url"]}', code_s))
                    if chk.get("impact"):
                        story.append(Paragraph(f'  Kockázat: {chk["impact"]}', warn_s))
                    if chk.get("detail"):
                        story.append(Paragraph(f'  Részlet: {chk["detail"][:200]}', code_s))
                    if chk.get("evidence"):
                        story.append(Paragraph(f'  Bizonyíték: {chk["evidence"][:250]}', code_s))
                    if chk.get("fix"):
                        story.append(Paragraph(f'  Javítás: {chk["fix"][:200]}', code_s))

        elif rtype == "cookies":
            story.append(Paragraph("Cookie Security", h2_s))
            score = res.get("score", 0)
            grade = res.get("grade", "?")
            sc = "#3fb950" if score >= 80 else "#d29922" if score >= 60 else "#da3633"
            story.append(Paragraph(
                f'Score: <font color="{sc}"><b>{score}/100  Grade {grade}</b></font>', body_s))
            checks = res.get("checks", [])
            if not checks:
                story.append(Paragraph(
                    res.get("note", "Nem található Set-Cookie fejléc a főoldalon."), meta_s))
            for chk in checks:
                name = chk.get("name", "?")
                if chk.get("status") == "PASS":
                    story.append(Paragraph(f'✓ Cookie: {name}  (Secure ✓ HttpOnly ✓ SameSite ✓)', ok_s))
                else:
                    story.append(Paragraph(f'<font color="#ff7b72">✗ Cookie: {name}</font>', fail_s))
                    for iss in (chk.get("issues") or []):
                        sc_c = _SEV_COLOR.get(iss.get("severity", ""), "#8b949e")
                        story.append(Paragraph(
                            f'<font color="{sc_c}">  [{iss.get("severity","")}] Hiányzó: {iss.get("flag","")}</font>', warn_s))
                        if iss.get("impact"):
                            story.append(Paragraph(f'  Kockázat: {iss["impact"]}', code_s))
                        if iss.get("fix"):
                            story.append(Paragraph(f'  Javítás: {iss["fix"]}', code_s))
                    if chk.get("evidence"):
                        story.append(Paragraph(f'  Bizonyíték: {chk["evidence"][:200]}', code_s))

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
        "id": job_id, "stop_event": threading.Event(),
        "targets": targets, "target": targets[0],
        "started_at": datetime.now().isoformat(), "completed_at": None,
        "status": "running", "results": [],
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
        _exploit_jobs[job_id]["status"] = status
        _exploit_jobs[job_id]["completed_at"] = datetime.now().isoformat()
        socketio.emit("exploit_status", {"id": job_id, "status": status})
        _save_exploit_job(job_id)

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
    targets = rec.get("targets") or [rec.get("target", "")]
    pdf_bytes = _exploit_pdf_report(targets, rec["results"])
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
    targets = rec.get("targets") or [rec.get("target", "")]
    html_str = _exploit_html_report(targets, rec["results"])
    return send_file(
        BytesIO(html_str.encode("utf-8")),
        mimetype="text/html",
        as_attachment=True,
        download_name=f"exploit-report-{job_id}.html",
    )


def _exploit_html_report(targets, results: list) -> str:
    if isinstance(targets, str):
        targets = [targets]
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    exploit_results = [r for r in results if r.get("type") == "exploit_result"]
    confirmed_all  = [r for r in exploit_results if r["status"] == "CONFIRMED"]
    potential_all  = [r for r in exploit_results if r["status"] == "POTENTIAL"]
    not_expl_all   = [r for r in exploit_results if r["status"] == "NOT_EXPLOITABLE"]
    multi = len(targets) > 1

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
        tgt    = _esc(res.get("target", ""))
        nvd    = f'<a href="https://nvd.nist.gov/vuln/detail/{cve}" target="_blank" style="color:#58a6ff;text-decoration:none;">{cve}</a>' if cve else ""
        target_badge = f'<span class="badge-target" title="{tgt}">{tgt}</span>' if multi and tgt else ""
        return f"""
    <div class="card" style="border-left:4px solid {sc};">
      <div class="card-header">
        <span class="status-badge" style="background:{sc};">{STATUS_LABEL.get(st, st)}</span>
        <span class="title">{title}</span>
        <div class="badges">
          {f'<span class="badge-cve">{nvd}</span>' if cve else ''}
          {f'<span class="badge-plugin">{plugin}</span>' if plugin else ''}
          {f'<span class="badge-sev" style="color:{sevc};border-color:{sevc};">{sev}</span>' if sev else ''}
          {target_badge}
        </div>
      </div>
      {f'<div class="evidence"><pre>{ev}</pre></div>' if ev else ''}
      {f'<div class="hint"><span class="label">Request / Proof:</span><br><code>{hint}</code></div>' if hint else ''}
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

    def _target_section(tgt):
        tr = [r for r in exploit_results if r.get("target", targets[0]) == tgt]
        con = [r for r in tr if r["status"] == "CONFIRMED"]
        pot = [r for r in tr if r["status"] == "POTENTIAL"]
        cln = [r for r in tr if r["status"] == "NOT_EXPLOITABLE"]
        sev_cls = "confirmed" if con else ("potential" if pot else "clean")
        return f"""
<div class="target-block">
  <div class="target-header">
    <span class="target-url">{_esc(tgt)}</span>
    <div class="target-stats">
      <span class="ts confirmed">{len(con)} Confirmed</span>
      <span class="ts potential">{len(pot)} Potential</span>
      <span class="ts clean">{len(cln)} Not Exploitable</span>
      <span class="ts total">{len(tr)} Total</span>
    </div>
  </div>
  {_group("Confirmed Exploitable", "✗", "#f85149", con)}
  {_group("Potential / Partial", "⚠", "#d29922", pot)}
  {_group("Not Exploitable", "✓", "#3fb950", cln)}
</div>"""

    target_header_display = _esc(targets[0]) if len(targets) == 1 else f"{len(targets)} targets"
    targets_meta = " &nbsp;|&nbsp; ".join(f'<b>{_esc(t)}</b>' for t in targets) if multi else f'<b>{_esc(targets[0])}</b>'

    global_summary = ""
    if multi:
        rows = ""
        for t in targets:
            tr = [r for r in exploit_results if r.get("target", targets[0]) == t]
            con = sum(1 for r in tr if r["status"] == "CONFIRMED")
            pot = sum(1 for r in tr if r["status"] == "POTENTIAL")
            cln = sum(1 for r in tr if r["status"] == "NOT_EXPLOITABLE")
            rows += f"""<tr>
  <td class="url-cell">{_esc(t)}</td>
  <td class="num-cell confirmed-num">{con}</td>
  <td class="num-cell potential-num">{pot}</td>
  <td class="num-cell clean-num">{cln}</td>
  <td class="num-cell total-num">{len(tr)}</td>
</tr>"""
        global_summary = f"""
<section>
  <h2 style="color:#58a6ff;">&#9776; Multi-Target Summary</h2>
  <table class="summary-table">
    <thead><tr><th>Target URL</th><th>Confirmed</th><th>Potential</th><th>Not Exploitable</th><th>Total</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>"""

    main_content = ""
    if multi:
        main_content = "\n".join(_target_section(t) for t in targets)
    else:
        main_content = f"""
{_group("Confirmed Exploitable", "✗", "#f85149", confirmed_all)}
{_group("Potential / Partial", "⚠", "#d29922", potential_all)}
{_group("Not Exploitable", "✓", "#3fb950", not_expl_all)}"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exploit Report — {target_header_display}</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; }}
  body {{ background:#0d1117; color:#c9d1d9; font-family:'Segoe UI',system-ui,sans-serif; margin:0; padding:24px; }}
  h1 {{ color:#58a6ff; font-size:1.6rem; margin-bottom:4px; }}
  .meta {{ color:#8b949e; font-size:.85rem; margin-bottom:8px; }}
  .meta-targets {{ color:#8b949e; font-size:.82rem; margin-bottom:20px; line-height:1.6; }}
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
  .badge-target {{ font-size:.72rem; background:#0e4429; border:1px solid #26a641; color:#3fb950; padding:2px 8px; border-radius:4px; max-width:220px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  .evidence {{ padding:10px 16px; }}
  .evidence pre {{ background:#0d1117; border:1px solid #30363d; border-radius:6px; padding:10px; font-size:.78rem; overflow-x:auto; white-space:pre-wrap; word-break:break-all; margin:0; color:#c9d1d9; }}
  .hint {{ padding:6px 16px 4px; font-size:.8rem; }}
  .fix  {{ padding:4px 16px 12px; font-size:.8rem; color:#8b949e; }}
  .label {{ color:#8b949e; font-size:.75rem; text-transform:uppercase; letter-spacing:.05em; }}
  code {{ background:#0d1117; border-radius:4px; padding:4px 6px; font-size:.78rem; color:#c9d1d9; word-break:break-all; }}
  .target-block {{ border:1px solid #30363d; border-radius:10px; margin-bottom:32px; overflow:hidden; }}
  .target-header {{ background:#161b22; border-bottom:2px solid #388bfd; padding:14px 18px; display:flex; flex-wrap:wrap; align-items:center; gap:12px; }}
  .target-url {{ font-size:.95rem; font-weight:700; color:#58a6ff; word-break:break-all; flex:1; }}
  .target-stats {{ display:flex; gap:8px; flex-wrap:wrap; }}
  .ts {{ font-size:.75rem; font-weight:600; padding:3px 10px; border-radius:12px; }}
  .ts.confirmed {{ background:rgba(248,81,73,.15); color:#f85149; border:1px solid rgba(248,81,73,.3); }}
  .ts.potential  {{ background:rgba(210,153,34,.15); color:#d29922; border:1px solid rgba(210,153,34,.3); }}
  .ts.clean      {{ background:rgba(63,185,80,.12); color:#3fb950; border:1px solid rgba(63,185,80,.3); }}
  .ts.total      {{ background:#21262d; color:#8b949e; border:1px solid #30363d; }}
  .target-block section {{ padding:16px 18px 0; }}
  .target-block section:last-child {{ padding-bottom:16px; }}
  .summary-table {{ width:100%; border-collapse:collapse; font-size:.85rem; }}
  .summary-table th {{ background:#1c2128; color:#8b949e; font-size:.75rem; text-transform:uppercase; letter-spacing:.04em; padding:8px 12px; text-align:left; border-bottom:1px solid #30363d; }}
  .summary-table td {{ padding:8px 12px; border-bottom:1px solid #21262d; }}
  .summary-table tr:last-child td {{ border-bottom:none; }}
  .url-cell {{ color:#58a6ff; word-break:break-all; }}
  .num-cell {{ text-align:center; font-weight:700; }}
  .confirmed-num {{ color:#f85149; }}
  .potential-num  {{ color:#d29922; }}
  .clean-num      {{ color:#3fb950; }}
  .total-num      {{ color:#58a6ff; }}
  footer {{ margin-top:40px; border-top:1px solid #21262d; padding-top:12px; color:#8b949e; font-size:.8rem; }}
  @media print {{ body {{ background:#fff; color:#000; }} .card {{ border-color:#ccc; }} }}
</style>
</head>
<body>
<h1>WP-Scan-GUI — Exploit Engine Report</h1>
<p class="meta">
  <b>Generated:</b> {now} &nbsp;|&nbsp;
  <b>Author:</b> Mocsári Richárd · MRX
</p>
<p class="meta-targets"><b>{"Targets" if multi else "Target"}:</b> {targets_meta}</p>
<hr>

<div class="summary-bar">
  <div class="sb-item confirmed"><div class="num">{len(confirmed_all)}</div><div class="lbl">Confirmed</div></div>
  <div class="sb-item potential"><div class="num">{len(potential_all)}</div><div class="lbl">Potential</div></div>
  <div class="sb-item clean"><div class="num">{len(not_expl_all)}</div><div class="lbl">Not Exploitable</div></div>
  <div class="sb-item total"><div class="num">{len(exploit_results)}</div><div class="lbl">Total Tested</div></div>
</div>

{global_summary}

{main_content}

<footer>
  Generated by <b>WP-Scan-GUI</b> · For authorized penetration testing only ·
  CVE links: <a href="https://nvd.nist.gov/" style="color:#58a6ff;">NVD / NIST</a>
</footer>
</body>
</html>"""
    return html


def _exploit_pdf_report(targets, results: list) -> bytes:
    if isinstance(targets, str):
        targets = [targets]
    multi = len(targets) > 1

    buf = BytesIO()
    PAGE_W = A4[0] - 4*cm  # usable width

    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    ST   = getSampleStyleSheet()
    BG   = colors.HexColor("#0d1117")
    CARD = colors.HexColor("#161b22")
    HDR  = colors.HexColor("#1c2128")
    HDR2 = colors.HexColor("#21262d")
    BORD = colors.HexColor("#30363d")
    ACC  = colors.HexColor("#58a6ff")
    ACC2 = colors.HexColor("#79c0ff")
    RED  = colors.HexColor("#da3633")
    RED2 = colors.HexColor("#f85149")
    YEL  = colors.HexColor("#d29922")
    GRN  = colors.HexColor("#3fb950")
    TXT  = colors.HexColor("#c9d1d9")
    MUT  = colors.HexColor("#8b949e")
    TGT  = colors.HexColor("#388bfd")

    _SEV_COL = {
        "CRITICAL": colors.HexColor("#f85149"),
        "HIGH":     colors.HexColor("#ff7b72"),
        "MEDIUM":   colors.HexColor("#d29922"),
        "LOW":      colors.HexColor("#3fb950"),
        "INFO":     colors.HexColor("#8b949e"),
    }
    _SEV_HEX = {
        "CRITICAL": "f85149", "HIGH": "ff7b72",
        "MEDIUM": "d29922",   "LOW": "3fb950", "INFO": "8b949e",
    }
    _ST_COL = {
        "CONFIRMED":       RED,
        "POTENTIAL":       YEL,
        "NOT_EXPLOITABLE": GRN,
        "ERROR":           MUT,
    }
    _ST_HEX = {
        "CONFIRMED": "da3633", "POTENTIAL": "d29922",
        "NOT_EXPLOITABLE": "3fb950", "ERROR": "8b949e",
    }
    _ST_LABEL = {
        "CONFIRMED": "CONFIRMED", "POTENTIAL": "POTENTIAL",
        "NOT_EXPLOITABLE": "NOT EXPLOITABLE", "ERROR": "ERROR",
    }

    def ps(name, **kw):
        base = kw.pop("parent", ST["Normal"])
        return ParagraphStyle(name, parent=base, **kw)

    title_s  = ps("T",    textColor=ACC,  fontSize=16, spaceAfter=6,  fontName="Helvetica-Bold", spaceBefore=4)
    by_s     = ps("BY",   textColor=MUT,  fontSize=8,  spaceAfter=6)
    meta_s   = ps("M",    textColor=MUT,  fontSize=8,  spaceAfter=14)
    h2_s     = ps("H2",   textColor=ACC2, fontSize=11, spaceAfter=6,  spaceBefore=14, fontName="Helvetica-Bold")
    tgt_h_s  = ps("TH",   textColor=ACC,  fontSize=10, spaceAfter=4,  spaceBefore=12, fontName="Helvetica-Bold")
    body_s   = ps("B",    textColor=TXT,  fontSize=9,  spaceAfter=3)
    sev_s    = ps("SEV",  textColor=TXT,  fontSize=8,  spaceAfter=2,  leftIndent=4)
    code_s   = ps("C",    textColor=TXT,  fontSize=7,  fontName="Courier", spaceAfter=2, leftIndent=4, leading=10)
    lbl_s    = ps("LBL",  textColor=MUT,  fontSize=7,  spaceAfter=1,  leftIndent=4, fontName="Helvetica-Bold")

    def tbl_style(extra=None):
        base = [
            ("BACKGROUND",     (0, 0), (-1, 0), HDR2),
            ("TEXTCOLOR",      (0, 0), (-1, 0), MUT),
            ("FONTSIZE",       (0, 0), (-1, 0), 7),
            ("FONTNAME",       (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID",           (0, 0), (-1, -1), 0.4, BORD),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CARD, HDR]),
            ("TEXTCOLOR",      (0, 1), (-1, -1), TXT),
            ("FONTSIZE",       (0, 1), (-1, -1), 8),
            ("TOPPADDING",     (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",  (0, 0), (-1, -1), 5),
            ("LEFTPADDING",    (0, 0), (-1, -1), 6),
            ("RIGHTPADDING",   (0, 0), (-1, -1), 6),
        ]
        if extra:
            base += extra
        return TableStyle(base)

    def _safe(s):
        return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def _finding_card(res):
        """Return a list of flowables representing one finding card."""
        st   = res.get("status", "ERROR")
        stc  = _ST_COL.get(st, MUT)
        stl  = _ST_LABEL.get(st, st)
        sev  = res.get("severity", "")
        sevc = _SEV_COL.get(sev, MUT)
        cve  = res.get("cve", "")
        plug = res.get("plugin", "")
        titl = _safe(res.get("title", "—"))
        ev   = _safe(res.get("evidence", ""))
        hint = res.get("hint", "")
        fix  = _safe(res.get("fix", ""))
        tgt  = _safe(res.get("target", ""))

        st_hex  = _ST_HEX.get(st, "8b949e")
        sev_hex = _SEV_HEX.get(sev, "8b949e")

        header_parts = []
        header_parts.append(
            f'<font color="#{st_hex}"><b>[{stl}]</b></font>  <b>{titl}</b>')
        if sev:
            header_parts.append(
                f'  <font color="#{sev_hex}">[{sev}]</font>')
        if cve:
            header_parts.append(f'  <font color="#58a6ff">{_safe(cve)}</font>')
        if plug:
            header_parts.append(f'  <font color="#8b949e">({_safe(plug)})</font>')
        if multi and tgt:
            header_parts.append(f'  <font color="#3fb950">↳ {tgt}</font>')

        inner = []
        inner.append(Paragraph("".join(header_parts), sev_s))

        if cve:
            inner.append(Paragraph(
                f'<font color="#8b949e">CVE reference:</font> '
                f'<font color="#58a6ff">https://nvd.nist.gov/vuln/detail/{_safe(cve)}</font>',
                code_s))

        if ev:
            inner.append(Paragraph("EVIDENCE:", lbl_s))
            for line in ev.splitlines():
                if line.strip():
                    inner.append(Paragraph(_safe(line)[:200], code_s))

        if hint:
            inner.append(Paragraph("REQUEST / PROOF:", lbl_s))
            for line in _safe(hint).splitlines():
                if line.strip():
                    inner.append(Paragraph(line[:200], code_s))

        if fix:
            inner.append(Paragraph("REMEDIATION:", lbl_s))
            inner.append(Paragraph(fix, body_s))

        card_data = [[inner]]
        card = Table(card_data, colWidths=[PAGE_W])
        card.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), CARD),
            ("BOX",           (0, 0), (-1, -1), 0.6, stc),
            ("LEFTPADDING",   (0, 0), (-1, -1), 10),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 10),
            ("TOPPADDING",    (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
        ]))
        return [card, Spacer(1, 0.2*cm)]

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    exploit_results = [r for r in results if r.get("type") == "exploit_result"]
    confirmed_all  = [r for r in exploit_results if r["status"] == "CONFIRMED"]
    potential_all  = [r for r in exploit_results if r["status"] == "POTENTIAL"]
    not_expl_all   = [r for r in exploit_results if r["status"] == "NOT_EXPLOITABLE"]

    def _draw_bg(canv, doc):
        canv.saveState()
        canv.setFillColor(BG)
        canv.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
        canv.restoreState()

    story = []
    story.append(Paragraph("WP-Scan-GUI — Exploit Engine Report", title_s))
    story.append(Paragraph(
        "Prepared by <b>Mocsári Richárd</b>  ·  MRX  ·  For authorized penetration testing only",
        by_s))
    tgt_display = targets[0] if not multi else f"{len(targets)} targets"
    story.append(Paragraph(
        f"Target(s): <b>{_safe(tgt_display)}</b>  |  Generated: <b>{now}</b>",
        meta_s))
    story.append(HRFlowable(width="100%", thickness=0.5, color=BORD, spaceAfter=10))

    # Global summary bar
    story.append(Paragraph("Executive Summary", h2_s))
    rc = "#f85149" if confirmed_all else "#3fb950"
    stat_data = [
        ["Confirmed", "Potential", "Not Exploitable", "Total Tested"],
        [
            Paragraph(f'<font color="{rc}"><b>{len(confirmed_all)}</b></font>', body_s),
            Paragraph(f'<font color="#d29922"><b>{len(potential_all)}</b></font>', body_s),
            Paragraph(f'<font color="#3fb950"><b>{len(not_expl_all)}</b></font>', body_s),
            Paragraph(f'<font color="#58a6ff"><b>{len(exploit_results)}</b></font>', body_s),
        ],
    ]
    st_tbl = Table(stat_data, colWidths=[PAGE_W / 4] * 4)
    st_tbl.setStyle(tbl_style([
        ("FONTSIZE",      (0, 1), (-1, -1), 18),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 1), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 12),
    ]))
    story.append(st_tbl)
    story.append(Spacer(1, .4*cm))

    # Per-target summary table (multi only)
    if multi:
        story.append(Paragraph("Target Breakdown", h2_s))
        breakdown_data = [["Target URL", "Confirmed", "Potential", "Not Exploitable", "Total"]]
        for t in targets:
            tr = [r for r in exploit_results if r.get("target", targets[0]) == t]
            con = sum(1 for r in tr if r["status"] == "CONFIRMED")
            pot = sum(1 for r in tr if r["status"] == "POTENTIAL")
            cln = sum(1 for r in tr if r["status"] == "NOT_EXPLOITABLE")
            breakdown_data.append([
                Paragraph(_safe(t), ps("url", textColor=ACC, fontSize=7, fontName="Courier")),
                Paragraph(f'<font color="#f85149"><b>{con}</b></font>', body_s),
                Paragraph(f'<font color="#d29922"><b>{pot}</b></font>', body_s),
                Paragraph(f'<font color="#3fb950"><b>{cln}</b></font>', body_s),
                Paragraph(f'<font color="#58a6ff"><b>{len(tr)}</b></font>', body_s),
            ])
        bd_tbl = Table(breakdown_data,
                       colWidths=[PAGE_W * 0.44, PAGE_W * 0.14, PAGE_W * 0.14,
                                  PAGE_W * 0.14, PAGE_W * 0.14])
        bd_tbl.setStyle(tbl_style([
            ("ALIGN",  (1, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(bd_tbl)
        story.append(Spacer(1, .4*cm))

    def _render_group(title, group, icon):
        if not group:
            return
        story.append(Paragraph(f"{icon}  {title}  ({len(group)})", h2_s))
        for res in group:
            story.extend(_finding_card(res))

    if multi:
        for tgt in targets:
            tr = [r for r in exploit_results if r.get("target", targets[0]) == tgt]
            if not tr:
                continue
            con = [r for r in tr if r["status"] == "CONFIRMED"]
            pot = [r for r in tr if r["status"] == "POTENTIAL"]
            cln = [r for r in tr if r["status"] == "NOT_EXPLOITABLE"]
            story.append(HRFlowable(width="100%", thickness=1.5, color=TGT, spaceAfter=4))
            story.append(Paragraph(
                f'<font color="#388bfd">&#9654;</font>  <b>{_safe(tgt)}</b>  '
                f'<font color="#8b949e">[{len(con)} confirmed / {len(pot)} potential / {len(cln)} clean]</font>',
                tgt_h_s))
            story.append(Spacer(1, .15*cm))
            _render_group("Confirmed Exploitable", con, "✗")
            _render_group("Potential / Partial",   pot, "⚠")
            _render_group("Not Exploitable",       cln, "✓")
    else:
        _render_group("Confirmed Exploitable", confirmed_all, "✗")
        _render_group("Potential / Partial",   potential_all, "⚠")
        _render_group("Not Exploitable",       not_expl_all,  "✓")

    doc.build(story, onFirstPage=_draw_bg, onLaterPages=_draw_bg)
    return buf.getvalue()


# ── Auto Pentest routes ────────────────────────────────────────────────────────

@app.route("/api/auto/start", methods=["POST"])
def api_auto_start():
    data        = request.get_json(force=True) or {}
    target      = (data.get("target") or "").strip()
    if not target:
        return jsonify({"error": "Target URL is required"}), 400
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    api_token    = (data.get("api_token") or "").strip() or None
    opts         = data.get("opts") or {}
    wpscan_mode  = data.get("wpscan_mode", "full")
    if wpscan_mode not in SCAN_MODES:
        wpscan_mode = "full"
    do_bf        = bool(data.get("do_bf", True))
    bf_wordlist  = (data.get("bf_wordlist") or "").strip() or None
    bf_usernames = [u.strip() for u in (data.get("bf_usernames") or "").split(",") if u.strip()]

    job_id = uuid.uuid4().hex[:8]
    _auto_jobs[job_id] = {
        "id": job_id, "target": target,
        "started_at": datetime.now().isoformat(), "completed_at": None,
        "stop_event": threading.Event(), "status": "running",
        "phases": {
            "wpscan":     {"status": "pending", "msg": ""},
            "wp_tools":   {"status": "pending", "msg": ""},
            "exploit":    {"status": "pending", "msg": ""},
            "bruteforce": {"status": "pending", "msg": ""},
        },
        "scan_id": None, "wp_job_id": None, "exploit_job_id": None, "bf_id": None,
    }
    threading.Thread(
        target=_run_auto_pentest,
        args=(job_id, target, api_token, opts, wpscan_mode, do_bf, bf_wordlist, bf_usernames),
        daemon=True
    ).start()
    return jsonify({"id": job_id, "target": target})


@app.route("/api/auto/<job_id>/stop", methods=["POST"])
def api_auto_stop(job_id):
    rec = _auto_jobs.get(job_id)
    if not rec:
        return jsonify({"error": "Not found"}), 404
    rec["stop_event"].set()
    # Propagate stop to active sub-jobs
    for sid in [rec.get("scan_id")]:
        if sid and sid in _scans:
            sr = _scans[sid]
            sr["stop_event"].set()
            p = sr.get("process")
            if p:
                try: p.terminate()
                except OSError: pass
    return jsonify({"ok": True})


@app.route("/api/auto/<job_id>/status", methods=["GET"])
def api_auto_status(job_id):
    rec = _auto_jobs.get(job_id)
    if not rec:
        return jsonify({"error": "Not found"}), 404
    return jsonify({
        "id": job_id, "status": rec["status"], "target": rec["target"],
        "phases": rec["phases"],
        "scan_id": rec.get("scan_id"), "wp_job_id": rec.get("wp_job_id"),
        "exploit_job_id": rec.get("exploit_job_id"), "bf_id": rec.get("bf_id"),
        "started_at": rec["started_at"], "completed_at": rec.get("completed_at"),
    })


def _free_port(start: int = 5100) -> int:
    import socket as _s
    for port in range(start, start + 500):
        with _s.socket(_s.AF_INET, _s.SOCK_STREAM) as sock:
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise RuntimeError("No free port found in range")


if __name__ == "__main__":
    _load_persisted_jobs()
    port = _free_port()
    print("=" * 44, flush=True)
    print(f"  WP-Scan-GUI  →  http://localhost:{port}", flush=True)
    print("=" * 44, flush=True)
    socketio.run(app, host="0.0.0.0", port=port, debug=False)
