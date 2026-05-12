"""
WordPress-specific security tools — kiegészítés a WPScan mellé.
Minden függvény: (target, stop_event, emit) → dict
emit('line', szöveg)  → főterminálba
emit('result', dict)  → strukturált eredmény panel
"""

import re
import json
import threading
from urllib.parse import urljoin, urlparse

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0 Safari/537.36"
    )
}
_TIMEOUT = 12


def _sess(opts=None):
    s = requests.Session()
    s.verify = False
    s.headers.update(_HEADERS)
    if opts and opts.get("random_agent"):
        import random, string
        s.headers["User-Agent"] = "wp-tools/" + "".join(random.choices(string.ascii_lowercase, k=8))
    if opts and opts.get("proxy"):
        proxy_url = opts["proxy"].strip()
        s.proxies = {"http": proxy_url, "https": proxy_url}
    return s


def _url(base, path):
    return urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def _get(s, base, path, **kw):
    try:
        return s.get(_url(base, path), timeout=_TIMEOUT, allow_redirects=True, **kw)
    except Exception:
        return None


def _head(s, base, path, **kw):
    try:
        return s.head(_url(base, path), timeout=_TIMEOUT, allow_redirects=True, **kw)
    except Exception:
        return None


def _post(s, base, path, data=None, **kw):
    try:
        return s.post(_url(base, path), data=data, timeout=_TIMEOUT, **kw)
    except Exception:
        return None


# ── 1. REST API user enumeration ───────────────────────────────────────────────

def rest_api_users(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", "[*] Checking WordPress REST API user enumeration…")

    endpoints = [
        "/wp-json/wp/v2/users",
        "/wp-json/wp/v2/users?per_page=100",
        "/?rest_route=/wp/v2/users",
        "/?rest_route=/wp/v2/users&per_page=100",
    ]

    found = []
    for ep in endpoints:
        if stop_event.is_set():
            break
        r = _get(s, target, ep)
        if r is None:
            emit("line", f"[!] Connection failed: {ep}")
            continue

        emit("line", f"[i] {ep} → HTTP {r.status_code}")

        if r.status_code == 200:
            try:
                users = r.json()
                if isinstance(users, list) and users:
                    emit("line", f"[+] REST API user endpoint EXPOSED: {ep}")
                    emit("line", f"[+] Found {len(users)} user(s):")
                    for u in users:
                        uid  = u.get("id", "?")
                        slug = u.get("slug", "?")
                        name = u.get("name", "?")
                        link = u.get("link", "")
                        emit("line", f"    [+] ID:{uid}  login:{slug}  name:{name}")
                        found.append({"id": uid, "slug": slug, "name": name, "link": link})
                    break
                else:
                    emit("line", "[i] REST API returned empty user list (may be filtered)")
            except Exception:
                emit("line", f"[i] Non-JSON response from {ep}")
        elif r.status_code == 401:
            emit("line", f"[i] Authentication required — REST API exists but protected")
        elif r.status_code == 403:
            emit("line", f"[i] REST API user endpoint blocked (403)")

    # Author archive fallback
    emit("line", "\n[*] Trying author enumeration via /?author=N …")
    for uid in range(1, 6):
        if stop_event.is_set():
            break
        r = _get(s, target, f"/?author={uid}")
        if r and r.status_code in (200, 301, 302):
            m = re.search(r'/author/([^/"\'<>\s]+)', r.url + r.text[:2000])
            if m:
                slug = m.group(1)
                if not any(f["slug"] == slug for f in found):
                    emit("line", f"    [+] Author ID {uid} → login: {slug}")
                    found.append({"id": uid, "slug": slug, "name": slug, "link": ""})

    if not found:
        emit("line", "[i] No users found via REST API or author enumeration")

    emit("result", {"type": "rest_users", "users": found})
    return found


# ── 2. xmlrpc.php tester ───────────────────────────────────────────────────────

def xmlrpc_test(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", "[*] Testing xmlrpc.php…")

    r = _head(s, target, "/xmlrpc.php")
    status = r.status_code if r else 0

    if status == 404:
        emit("line", "[-] xmlrpc.php not found (404) — XML-RPC disabled or removed ✓")
        emit("result", {"type": "xmlrpc", "enabled": False, "status": 404})
        return

    emit("line", f"[+] xmlrpc.php reachable (HTTP {status})")

    payload = (
        '<?xml version="1.0"?>'
        "<methodCall><methodName>system.listMethods</methodName>"
        "<params></params></methodCall>"
    )
    r2 = _post(s, target, "/xmlrpc.php", data=payload,
               headers={"Content-Type": "text/xml"})

    if r2 is None:
        emit("line", "[!] POST to xmlrpc.php failed")
        emit("result", {"type": "xmlrpc", "enabled": False})
        return

    methods = []
    if "listMethods" in (r2.text or "") or "<string>" in (r2.text or ""):
        methods = re.findall(r"<string>([^<]+)</string>", r2.text)
        emit("line", f"[+] XML-RPC ENABLED — {len(methods)} methods available")

        for m in sorted(methods)[:30]:
            emit("line", f"    [i] {m}")
        if len(methods) > 30:
            emit("line", f"    … and {len(methods) - 30} more")

        dangerous = [
            "system.multicall", "wp.getUsersBlogs", "wp.getUsers",
            "wp.editPost", "wp.deletePost", "wp.newPost",
        ]
        found_dangerous = [m for m in dangerous if m in methods]
        if found_dangerous:
            emit("line", f"\n[!!] DANGEROUS methods found: {', '.join(found_dangerous)}")

        if "system.multicall" in methods:
            emit("line", "[!!] system.multicall ENABLED — brute force amplification attack possible")
            emit("line", "     An attacker can try 1000 passwords in a single HTTP request")

        if "wp.getUsersBlogs" in methods:
            emit("line", "[!] wp.getUsersBlogs — credential testing possible without lockout")

        emit("result", {
            "type": "xmlrpc", "enabled": True,
            "method_count": len(methods), "methods": methods,
            "dangerous": found_dangerous,
        })
    elif r2.status_code in (403, 405):
        emit("line", f"[i] xmlrpc.php exists but requests are blocked (HTTP {r2.status_code})")
        emit("result", {"type": "xmlrpc", "enabled": False, "blocked": True})
    else:
        emit("line", f"[i] Unexpected response: HTTP {r2.status_code}")
        emit("result", {"type": "xmlrpc", "enabled": False})


# ── 3. Security hardening checker ─────────────────────────────────────────────

HARDENING_CHECKS = [
    ("readme.html",              "README.html exposed (WP version leak)",          "HIGH"),
    ("license.txt",              "license.txt exposed",                             "LOW"),
    ("wp-config.php",            "wp-config.php publicly accessible",               "CRITICAL"),
    ("wp-config.php.bak",        "wp-config.php backup exposed",                    "CRITICAL"),
    ("wp-config.php~",           "wp-config.php temp file exposed",                 "CRITICAL"),
    ("wp-config-backup.php",     "wp-config backup (2) exposed",                    "CRITICAL"),
    ("wp-admin/install.php",     "Install script accessible",                       "HIGH"),
    ("wp-cron.php",              "wp-cron.php public (DoS / resource abuse risk)",  "MEDIUM"),
    ("xmlrpc.php",               "XML-RPC enabled",                                 "MEDIUM"),
    ("wp-content/debug.log",     "Debug log exposed",                               "HIGH"),
    (".htaccess",                ".htaccess file exposed",                           "HIGH"),
    ("wp-login.php",             "Login page accessible (brute force surface)",     "INFO"),
    ("wp-includes/",            "wp-includes directory listing",                    "MEDIUM"),
    ("wp-content/uploads/",     "Uploads directory listing",                        "MEDIUM"),
    ("wp-content/plugins/",     "Plugins directory listing",                        "LOW"),
    ("wp-content/themes/",      "Themes directory listing",                         "LOW"),
]

_SEVERITY_SCORE = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 6, "LOW": 3, "INFO": 0}


def hardening_check(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", "[*] Running WordPress hardening audit…")
    results = []
    score = 100

    for path, desc, sev in HARDENING_CHECKS:
        if stop_event.is_set():
            break

        # Directory listing: check body for "Index of"
        is_dirlist = path.endswith("/")
        if is_dirlist:
            r = _get(s, target, path)
            is_fail = bool(r and r.status_code == 200 and "Index of" in r.text)
        else:
            r = _head(s, target, path)
            is_fail = bool(r and r.status_code == 200)

        status = r.status_code if r else 0

        if is_fail:
            score -= _SEVERITY_SCORE.get(sev, 5)
            emit("line", f"[!] [{sev}] {desc} ({_url(target, path)})")
            results.append({"path": path, "desc": desc, "severity": sev,
                            "status": "FAIL", "http": status})
        else:
            emit("line", f"[+] [OK]  {desc.split('(')[0].strip()}")
            results.append({"path": path, "desc": desc, "severity": sev,
                            "status": "PASS", "http": status})

    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    emit("line", f"\n[*] Hardening Score: {score}/100  (Grade {grade})")
    if score >= 80:
        emit("line", "[+] Good security posture")
    elif score >= 60:
        emit("line", "[*] Moderate — some issues need attention")
    else:
        emit("line", "[!] Poor security posture — immediate action required")

    emit("result", {"type": "hardening", "score": score, "grade": grade, "checks": results})
    return results


# ── 4. Backup file finder ─────────────────────────────────────────────────────

def backup_scan(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", "[*] Scanning for exposed backup / sensitive files…")

    parsed  = urlparse(target)
    domain  = parsed.netloc.split(":")[0].replace("www.", "")
    parts   = domain.split(".")
    base    = parts[0] if parts else "site"

    patterns = [
        # WordPress specific
        "wp-config.php.bak", "wp-config.php.old", "wp-config.php~",
        "wp-config-backup.php", "wp-config.bak", "wp-config.old",
        "wp-content/debug.log", "wp-content/backup/", "wp-content/backups/",
        # Archive backups
        "backup.zip", "backup.tar.gz", "backup.tar", "backup.sql", "backup.gz",
        "wordpress.zip", "wordpress.tar.gz", "wp-backup.zip",
        "site.zip", "site.tar.gz", "website.zip",
        f"{base}.zip", f"{base}.tar.gz", f"{base}.sql",
        f"{domain}.zip", f"{domain}.tar.gz",
        # Database dumps
        "database.sql", "db.sql", "dump.sql", "mysql.sql", "data.sql",
        "site.sql", "wordpress.sql",
        # Logs
        "error.log", "debug.log", "php_error.log", "access.log",
        # Environment / config
        ".env", ".env.bak", ".env.old", "env.txt",
        # Apache / server
        ".htaccess.bak", "htaccess.bak", "web.config.bak",
        # Version control
        ".git/HEAD", ".git/config", ".svn/entries",
        # Old/temp
        "old/", "old_site/", "backup/", "backups/", "tmp/",
    ]

    found = []
    emit("line", f"[i] Checking {len(patterns)} patterns…\n")

    for pattern in patterns:
        if stop_event.is_set():
            break
        r = _head(s, target, pattern)
        if r is None:
            continue
        if r.status_code == 200:
            cl = r.headers.get("Content-Length", "?")
            ct = r.headers.get("Content-Type", "?").split(";")[0]
            emit("line", f"[!!] FOUND /{pattern}  [{r.status_code}] size:{cl}  {ct}")
            found.append({"path": pattern, "status": r.status_code,
                          "size": cl, "content_type": ct})
        elif r.status_code not in (404, 410):
            emit("line", f"[i] /{pattern} → {r.status_code}")

    if not found:
        emit("line", "\n[+] No exposed backup/sensitive files found")
    else:
        emit("line", f"\n[!!] {len(found)} exposed file(s) found!")

    emit("result", {"type": "backup", "found": found, "checked": len(patterns)})
    return found


# ── 5. Security header analyzer ───────────────────────────────────────────────

_SECURITY_HEADERS = [
    {
        "name": "Strict-Transport-Security",
        "desc": "Forces HTTPS connections (HSTS)",
        "severity": "HIGH",
        "fix": "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    },
    {
        "name": "X-Frame-Options",
        "desc": "Prevents clickjacking attacks",
        "severity": "MEDIUM",
        "fix": "X-Frame-Options: SAMEORIGIN",
    },
    {
        "name": "X-Content-Type-Options",
        "desc": "Prevents MIME type sniffing",
        "severity": "MEDIUM",
        "fix": "X-Content-Type-Options: nosniff",
    },
    {
        "name": "Content-Security-Policy",
        "desc": "Prevents XSS and code injection",
        "severity": "HIGH",
        "fix": "Content-Security-Policy: default-src 'self'",
    },
    {
        "name": "Referrer-Policy",
        "desc": "Controls referrer information leakage",
        "severity": "LOW",
        "fix": "Referrer-Policy: strict-origin-when-cross-origin",
    },
    {
        "name": "Permissions-Policy",
        "desc": "Restricts browser feature access",
        "severity": "LOW",
        "fix": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
]

_BAD_HEADERS = [
    ("X-Powered-By",   "Technology disclosure", "MEDIUM"),
    ("Server",         "Server version disclosure", "LOW"),
    ("X-Generator",    "Generator disclosure", "LOW"),
    ("X-Pingback",     "XML-RPC pingback exposed", "MEDIUM"),
]

_HDR_SCORE = {"HIGH": 15, "MEDIUM": 10, "LOW": 5}


def check_headers(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", "[*] Analyzing HTTP security headers…")

    r = _get(s, target, "/")
    if r is None:
        emit("line", "[!] Connection failed")
        emit("result", {"type": "headers", "score": 0, "checks": []})
        return

    hdrs = r.headers
    emit("line", f"[i] URL: {r.url}  HTTP {r.status_code}\n")

    results = []
    score = 100

    for chk in _SECURITY_HEADERS:
        if stop_event.is_set():
            break
        val = hdrs.get(chk["name"], "")
        if val:
            emit("line", f"[+] {chk['name']}: {val[:90]}")
            results.append({**chk, "status": "PASS", "value": val})
        else:
            score -= _HDR_SCORE.get(chk["severity"], 5)
            emit("line", f"[!] MISSING [{chk['severity']}] {chk['name']} — {chk['desc']}")
            emit("line", f"    Fix: {chk['fix']}")
            results.append({**chk, "status": "FAIL", "value": ""})

    emit("line", "")
    for hname, hdesc, hsev in _BAD_HEADERS:
        if stop_event.is_set():
            break
        val = hdrs.get(hname, "")
        if val:
            score -= _HDR_SCORE.get(hsev, 5)
            emit("line", f"[!] EXPOSED [{hsev}] {hname}: {val}  ({hdesc})")
            results.append({"name": hname, "desc": hdesc, "severity": hsev,
                            "status": "WARN", "value": val, "fix": f"Remove {hname} header"})
        else:
            emit("line", f"[+] {hname} not disclosed (good)")

    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    emit("line", f"\n[*] Header Security Score: {score}/100  (Grade {grade})")
    emit("result", {"type": "headers", "score": score, "grade": grade, "checks": results})
    return results


# ── 6. Sitemap + robots.txt recon ─────────────────────────────────────────────

_WP_PATHS = [
    "/wp-admin/",
    "/wp-login.php",
    "/wp-json/",
    "/wp-json/wp/v2/",
    "/feed/",
    "/?author=1",
    "/?author=2",
    "/?author=3",
    "/wp-content/",
    "/wp-content/uploads/",
    "/wp-content/plugins/",
    "/wp-content/themes/",
    "/xmlrpc.php",
    "/wp-cron.php",
    "/wp-signup.php",
    "/.well-known/",
]


def recon_sitemap(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", "[*] Parsing robots.txt and sitemaps…")

    discovered = []
    sitemap_urls = []

    # robots.txt
    r = _get(s, target, "/robots.txt")
    if r and r.status_code == 200:
        emit("line", "[+] robots.txt found:\n")
        for line in r.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            emit("line", f"    {line}")
            low = line.lower()
            if low.startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    discovered.append({"source": "robots.txt", "type": "Disallow", "url": path})
            elif low.startswith("allow:"):
                path = line.split(":", 1)[1].strip()
                if path:
                    discovered.append({"source": "robots.txt", "type": "Allow", "url": path})
            elif low.startswith("sitemap:"):
                url = line.split(":", 1)[1].strip()
                sitemap_urls.append(url)
                discovered.append({"source": "robots.txt", "type": "Sitemap", "url": url})
    else:
        emit("line", "[-] robots.txt not found")

    # Sitemaps
    for sm_path in ["/sitemap.xml", "/sitemap_index.xml", "/wp-sitemap.xml"]:
        if stop_event.is_set():
            break
        r = _get(s, target, sm_path)
        if r and r.status_code == 200:
            emit("line", f"\n[+] Sitemap found: {sm_path}")
            urls = re.findall(r"<loc>([^<]+)</loc>", r.text)
            emit("line", f"[i] {len(urls)} URL(s) in sitemap")
            for u in urls[:25]:
                emit("line", f"    [i] {u}")
                discovered.append({"source": sm_path, "type": "URL", "url": u})
            if len(urls) > 25:
                emit("line", f"    … and {len(urls) - 25} more")
                for u in urls[25:]:
                    discovered.append({"source": sm_path, "type": "URL", "url": u})

    # Common WP paths probe
    emit("line", "\n[*] Probing common WordPress paths…")
    for path in _WP_PATHS:
        if stop_event.is_set():
            break
        r = _head(s, target, path)
        if r is None:
            continue
        status = r.status_code
        mark = "[+]" if status in (200, 301, 302) else "[-]"
        emit("line", f"    {mark} {path} → HTTP {status}")
        if status in (200, 301, 302):
            discovered.append({"source": "probe", "type": "Path", "url": path, "http": status})

    emit("line", f"\n[*] Total discovered: {len(discovered)} item(s)")
    emit("result", {"type": "recon", "discovered": discovered})
    return discovered


# ── 7. Login page finder ──────────────────────────────────────────────────────

_LOGIN_PATHS = [
    "/wp-login.php", "/wp-admin/", "/login/", "/admin/", "/user/login",
    "/administrator/", "/admin/login", "/backend/", "/dashboard/",
    "/account/login", "/portal/", "/secure/login", "/members/login",
    "/signin", "/sign-in", "/auth/login", "/login.php", "/login.html",
    "/adminpanel/", "/control/", "/controlpanel/", "/cp/", "/panel/",
    "/manage/", "/management/", "/wp-admin/admin-ajax.php",
    "/?page_id=2", "/user", "/users/login", "/auth", "/login/index.php",
    "/admin/index.php", "/administrator/index.php",
    "/wp-login.php?action=register", "/wp-signup.php",
    "/_admin/", "/site/login", "/account/signin", "/home/login",
    "/wp-content/plugins/", "/wpadmin", "/wordpress/wp-login.php",
    "/blog/wp-login.php", "/cms/wp-login.php", "/wp/wp-login.php",
]

_LOGIN_KEYWORDS = [
    "password", "wp-login", "log in", "sign in", "username",
    "wp-submit", "user_login", "user_pass", "loginform", "login-form",
]


def login_finder(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", f"[*] Searching for login pages — {len(_LOGIN_PATHS)} paths to check…")

    found = []
    for path in _LOGIN_PATHS:
        if stop_event.is_set():
            break
        r = _get(s, target, path)
        if r is None:
            continue
        status = r.status_code
        if status not in (200, 301, 302):
            continue

        text_sample = r.text[:6000].lower() if status == 200 else ""
        is_login = any(kw in text_sample for kw in _LOGIN_KEYWORDS)
        redirect  = f" → {r.url}" if r.url and r.url.rstrip("/") != _url(target, path).rstrip("/") else ""
        tag = " ✓ login page" if is_login else ""

        mark = "[+]" if is_login else "[i]"
        emit("line", f"    {mark} {path} [{status}]{redirect}{tag}")
        found.append({
            "path": path, "url": r.url, "status": status, "is_login": is_login,
        })

    login_pages = [f for f in found if f["is_login"]]
    if not login_pages:
        emit("line", "\n[-] No confirmed login pages found")
    else:
        emit("line", f"\n[!!] {len(login_pages)} confirmed login page(s) found:")
        for lp in login_pages:
            emit("line", f"    [+] {lp['url']}")

    emit("result", {"type": "login_finder", "found": found,
                    "checked": len(_LOGIN_PATHS)})
    return found


# ── Run all ───────────────────────────────────────────────────────────────────

TOOLS = {
    "rest_users":   rest_api_users,
    "xmlrpc":       xmlrpc_test,
    "hardening":    hardening_check,
    "backup":       backup_scan,
    "headers":      check_headers,
    "recon":        recon_sitemap,
    "login_finder": login_finder,
}

TOOL_LABELS = {
    "rest_users":   "REST API Users",
    "xmlrpc":       "XML-RPC Test",
    "hardening":    "Hardening Audit",
    "backup":       "Backup Finder",
    "headers":      "Security Headers",
    "recon":        "Sitemap / Recon",
    "login_finder": "Login Page Finder",
}
