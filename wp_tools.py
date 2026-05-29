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
    # ── WordPress core files ──────────────────────────────────────────────────
    {
        "path": "readme.html",
        "desc": "README.html nyilvánosan elérhető",
        "detail": "A readme.html tartalmazza a WordPress verzióját, amit a támadók CVE-kereséshez használnak.",
        "severity": "HIGH",
        "fix": "Töröld a fájlt: rm readme.html, vagy tiltsd le .htaccess-ben: <Files readme.html> Deny from all </Files>",
        "impact": "WordPress verzióazonosítás → célzott CVE kihasználás",
    },
    {
        "path": "license.txt",
        "desc": "license.txt nyilvánosan elérhető",
        "detail": "A license.txt megmutatja a WordPress verzióját és erősíti a CMS fingerprint-et.",
        "severity": "LOW",
        "fix": "Töröld vagy tiltsd le: <Files license.txt> Deny from all </Files>",
        "impact": "CMS verzió megerősítés",
    },
    {
        "path": "wp-config.php",
        "desc": "wp-config.php nyilvánosan elérhető",
        "detail": "Az adatbázis jelszó, titkos kulcsok és egyéb érzékeny adatok teljes kompromittálódása.",
        "severity": "CRITICAL",
        "fix": "Helyezd a wp-config.php-t a web gyökér fölé, vagy korlátozd: <Files wp-config.php> Deny from all </Files>",
        "impact": "Teljes adatbázis hozzáférés, admin fiók átvétel",
    },
    {
        "path": "wp-config.php.bak",
        "desc": "wp-config.php backup (.bak) elérhető",
        "detail": "Biztonsági mentés fájl teljes konfigurációval — jelszavak, adatbázis-hitelesítő adatok.",
        "severity": "CRITICAL",
        "fix": "Töröld: rm wp-config.php.bak, soha ne hagyj backup-ot a webgyökérben",
        "impact": "Teljes adatbázis hozzáférés, titkos kulcsok kiszivárgása",
    },
    {
        "path": "wp-config.php~",
        "desc": "wp-config.php ideiglenes fájl (~) elérhető",
        "detail": "Szövegszerkesztő által létrehozott ideiglenes másolat teljes konfigurációval.",
        "severity": "CRITICAL",
        "fix": "Töröld: rm wp-config.php~",
        "impact": "Teljes adatbázis hozzáférés, titkos kulcsok kiszivárgása",
    },
    {
        "path": "wp-config-backup.php",
        "desc": "wp-config-backup.php elérhető",
        "detail": "Plugin vagy kézi mentés által hagyott config másolat.",
        "severity": "CRITICAL",
        "fix": "Töröld: rm wp-config-backup.php",
        "impact": "Teljes adatbázis hozzáférés",
    },
    {
        "path": "wp-admin/install.php",
        "desc": "WordPress telepítő (install.php) elérhető",
        "detail": "A telepítő script lehetővé teszi az oldal újratelepítését és admin fiók létrehozását.",
        "severity": "HIGH",
        "fix": "Töröld vagy tiltsd le a hozzáférést. Normál WP telepítésnél nem szükséges.",
        "impact": "Teljes WordPress visszaállítás / admin átvétel",
    },
    {
        "path": "wp-cron.php",
        "desc": "wp-cron.php nyilvánosan elérhető (DoS / resource abuse)",
        "detail": "Külső kérések trigger-elik a cron feladatokat, ami szervererőforrás-visszaéléshez vezet.",
        "severity": "MEDIUM",
        "fix": "Tiltsd le a wp-config.php-ban: define('DISABLE_WP_CRON', true); és állíts be rendszer cron-t.",
        "impact": "Erőforrás-visszaélés, DoS lehetőség",
    },
    {
        "path": "xmlrpc.php",
        "desc": "XML-RPC endpoint elérhető",
        "detail": "Az xmlrpc.php brute-force és DDoS amplification támadások célpontja (multicall technika).",
        "severity": "MEDIUM",
        "fix": "Tiltsd le: <Files xmlrpc.php> Deny from all </Files> — vagy wp-config.php: add_filter('xmlrpc_enabled', '__return_false');",
        "impact": "Brute-force jelszó feltörés, DDoS amplification (999 jelszó/kérés)",
    },
    {
        "path": "wp-content/debug.log",
        "desc": "WordPress debug log nyilvánosan elérhető",
        "detail": "A debug.log fájl adatbázis adatokat, fájlútvonalakat, belső hibákat és hitelesítési információkat tartalmazhat.",
        "severity": "HIGH",
        "fix": "Tiltsd le a debug módot: WP_DEBUG_LOG = false, vagy korlátozd .htaccess-ben",
        "impact": "Érzékeny belső adatok, fájlrendszer-struktúra, adatbázis részletek kiszivárgása",
    },
    {
        "path": ".htaccess",
        "desc": ".htaccess fájl nyilvánosan olvasható",
        "detail": "A .htaccess tartalmazza a szerver konfigurációt, URL rewrite szabályokat és esetleg érzékeny adatokat.",
        "severity": "HIGH",
        "fix": "Add hozzá .htaccess-hez: <Files .htaccess> Deny from all </Files>",
        "impact": "Szerver konfiguráció felderítés, rejtett útvonalak megismerése",
    },
    {
        "path": "wp-login.php",
        "desc": "Login oldal elérhető (brute-force felület)",
        "detail": "A wp-login.php-hoz való szabad hozzáférés lehetővé teszi az automatizált jelszó-feltörést.",
        "severity": "INFO",
        "fix": "Korlátozd IP-cím alapján, vagy add hozzá két-faktoros hitelesítést. Fontold meg a login URL módosítását.",
        "impact": "Brute-force jelszó feltörés, credential stuffing",
    },
    # ── Verzió / fingerprint kiszivárgás ──────────────────────────────────────
    {
        "path": "wp-links-opml.php",
        "desc": "OPML feed elérhető (WP verzió szivárgás)",
        "detail": "A wp-links-opml.php fejlécében szerepel a WordPress verzió (generator mező).",
        "severity": "MEDIUM",
        "fix": "Tiltsd le: <Files wp-links-opml.php> Deny from all </Files>",
        "impact": "WordPress verzió kiszivárgás → célzott CVE kihasználás",
    },
    {
        "path": "wp-trackback.php",
        "desc": "Trackback endpoint elérhető",
        "detail": "A trackback.php spam és SSRF támadások célpontja lehet.",
        "severity": "LOW",
        "fix": "Tiltsd le trackback-et: Settings → Discussion → disable trackbacks",
        "impact": "Spam, SSRF lehetőség",
    },
    {
        "path": "wp-signup.php",
        "desc": "Regisztrációs oldal nyilvánosan elérhető",
        "detail": "Nyitott regisztráció lehetővé teszi a tömeges spam-regisztrációt és potenciálisan subscriber-szintű kódfuttatást.",
        "severity": "MEDIUM",
        "fix": "Tiltsd le: Settings → General → töröld az 'Anyone can register' jelölőnégyzetet",
        "impact": "Spam regisztráció, subscriber-szintű exploit lehetőség",
    },
    {
        "path": "wp-activate.php",
        "desc": "Aktivációs oldal elérhető",
        "detail": "Ha a multisite regisztráció engedélyezett, az aktivációs oldal felhasználónév-enumeration-re használható.",
        "severity": "LOW",
        "fix": "Ha nincs szükség regisztrációra, tiltsd le a multisite funkciót",
        "impact": "Felhasználónév enumeration",
    },
    # ── Érzékeny fájlok ───────────────────────────────────────────────────────
    {
        "path": ".git/HEAD",
        "desc": "Git repository elérhető (.git/HEAD)",
        "detail": "A .git könyvtár elérhetősége esetén a teljes forráskód letölthető (git-dumper eszközzel), beleértve a titkos kulcsokat, API tokeneket.",
        "severity": "CRITICAL",
        "fix": "Tiltsd le: <DirectoryMatch /.git> Deny from all </DirectoryMatch>  — és soha ne deploy-olj webgyökérből git clone-nal",
        "impact": "Teljes forráskód kiszivárgás, titkos kulcsok, API tokenek, adatbázis jelszavak",
    },
    {
        "path": ".env",
        "desc": ".env konfiguráció fájl elérhető",
        "detail": "A .env fájl API kulcsokat, adatbázis jelszavakat, titkos kulcsokat és környezeti változókat tartalmaz.",
        "severity": "CRITICAL",
        "fix": "Tiltsd le: <Files .env> Deny from all </Files>  — soha ne legyen .env a webgyökérben",
        "impact": "API kulcsok, adatbázis jelszavak, titkos tokenek teljes kiszivárgása",
    },
    {
        "path": "phpinfo.php",
        "desc": "phpinfo() oldal elérhető",
        "detail": "A phpinfo() teljes PHP és szerver konfigurációt, path-okat, telepített modulokat és verziókat fed fel.",
        "severity": "HIGH",
        "fix": "Töröld: rm phpinfo.php  — sosem szabad éles szerveren hagyni",
        "impact": "PHP verzió, szerver config, fájlrendszer-útvonalak, telepített modulok felderítése",
    },
    {
        "path": "error_log",
        "desc": "PHP error_log fájl elérhető",
        "detail": "A PHP hibanaplók fájlútvonalakat, adatbázis-hibákat, függvényneveket és belső logikát szivárogtatnak ki.",
        "severity": "MEDIUM",
        "fix": "Tiltsd le: <Files error_log> Deny from all </Files>  — vagy módosítsd a log elérési útját php.ini-ben",
        "impact": "Belső hibák, fájlrendszer-struktúra, kódrészletek kiszivárgása",
    },
    # ── Könyvtár listázás ─────────────────────────────────────────────────────
    {
        "path": "wp-includes/",
        "desc": "wp-includes könyvtár listázása engedélyezett",
        "detail": "A könyvtár listázás megmutatja a telepített WordPress core fájlokat és verziókat.",
        "severity": "MEDIUM",
        "fix": "Adj hozzá .htaccess-hez: Options -Indexes",
        "impact": "Fájlstruktúra felderítés, verzióazonosítás",
    },
    {
        "path": "wp-content/uploads/",
        "desc": "Uploads könyvtár listázása engedélyezett",
        "detail": "Feltöltött fájlok, képek és esetleg PHP webshell-ek böngészhetők.",
        "severity": "MEDIUM",
        "fix": "Hozz létre wp-content/uploads/.htaccess: Options -Indexes",
        "impact": "Feltöltött fájlok enumerálása, esetleges webshell felfedezése",
    },
    {
        "path": "wp-content/plugins/",
        "desc": "Plugins könyvtár listázása engedélyezett",
        "detail": "Telepített plugin-ek listázása lehetővé teszi a sebezhető verziók célzott keresését.",
        "severity": "LOW",
        "fix": "Hozz létre wp-content/plugins/.htaccess: Options -Indexes",
        "impact": "Plugin enumeration → verzió-alapú CVE keresés",
    },
    {
        "path": "wp-content/themes/",
        "desc": "Themes könyvtár listázása engedélyezett",
        "detail": "Telepített témák listázása lehetővé teszi a sebezhető verziók felderítését.",
        "severity": "LOW",
        "fix": "Hozz létre wp-content/themes/.htaccess: Options -Indexes",
        "impact": "Téma enumeration → verzió-alapú CVE keresés",
    },
]

_SEVERITY_SCORE = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 6, "LOW": 3, "INFO": 0}

_EVIDENCE_LEN = 300  # max chars of response body to capture as evidence


def hardening_check(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", "[*] Running WordPress hardening audit…")
    results = []
    score = 100

    for chk in HARDENING_CHECKS:
        if stop_event.is_set():
            break

        path = chk["path"]
        desc = chk["desc"]
        sev  = chk["severity"]
        full_url = _url(target, path)

        is_dirlist = path.endswith("/")
        evidence   = ""

        if is_dirlist:
            r = _get(s, target, path)
            is_fail = bool(r and r.status_code == 200 and "Index of" in r.text)
            if is_fail and r:
                # Grab the first few listed filenames as evidence
                lines = [l.strip() for l in r.text.splitlines() if 'href' in l.lower() and 'index of' not in l.lower()]
                evidence = " | ".join(lines[:6]) or r.text[:_EVIDENCE_LEN]
        else:
            r = _head(s, target, path)
            is_fail = bool(r and r.status_code == 200)
            if is_fail:
                # Do a GET to capture a body snippet as evidence
                rg = _get(s, target, path)
                if rg:
                    body = rg.text[:_EVIDENCE_LEN].strip().replace("\n", " ").replace("\r", "")
                    cl   = rg.headers.get("Content-Length") or str(len(rg.content))
                    ct   = rg.headers.get("Content-Type", "").split(";")[0]
                    evidence = f"[{ct}] {cl} bytes — {body}"

        http_code = r.status_code if r else 0

        if is_fail:
            score -= _SEVERITY_SCORE.get(sev, 5)
            emit("line", f"[!] [{sev}] {desc}")
            emit("line", f"    URL: {full_url}  HTTP {http_code}")
            results.append({
                "path": path, "url": full_url, "desc": desc,
                "detail": chk.get("detail", ""), "severity": sev,
                "status": "FAIL", "http": http_code,
                "fix": chk.get("fix", ""), "impact": chk.get("impact", ""),
                "evidence": evidence,
            })
        else:
            emit("line", f"[+] [OK]  {desc.split('(')[0].split('—')[0].strip()}")
            results.append({
                "path": path, "url": full_url, "desc": desc,
                "detail": chk.get("detail", ""), "severity": sev,
                "status": "PASS", "http": http_code,
                "fix": chk.get("fix", ""), "impact": chk.get("impact", ""),
                "evidence": "",
            })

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
        "impact": "Hiánya esetén a böngésző HTTP-t is elfogad → man-in-the-middle, cookie-lopás",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
    },
    {
        "name": "X-Frame-Options",
        "desc": "Prevents clickjacking attacks",
        "severity": "MEDIUM",
        "fix": "X-Frame-Options: SAMEORIGIN",
        "impact": "Hiánya esetén az oldal iframe-be ágyazható → clickjacking, UI redressing támadás",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
    },
    {
        "name": "X-Content-Type-Options",
        "desc": "Prevents MIME type sniffing",
        "severity": "MEDIUM",
        "fix": "X-Content-Type-Options: nosniff",
        "impact": "Hiánya esetén a böngésző MIME-sniffinget végez → XSS feltöltött fájlokon keresztül",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
    },
    {
        "name": "Content-Security-Policy",
        "desc": "Prevents XSS and code injection",
        "severity": "HIGH",
        "fix": "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'",
        "impact": "Hiánya esetén nincs korlátozás a betöltött erőforrásokon → XSS, kód-injekció",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
    },
    {
        "name": "Referrer-Policy",
        "desc": "Controls referrer information leakage",
        "severity": "LOW",
        "fix": "Referrer-Policy: strict-origin-when-cross-origin",
        "impact": "Hiánya esetén az URL (token, session paraméterek) kiszivárog külső oldalaknak",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
    },
    {
        "name": "Permissions-Policy",
        "desc": "Restricts browser feature access",
        "severity": "LOW",
        "fix": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "impact": "Hiánya esetén beágyazott scriptek hozzáférhetnek kamerához, mikrofonhoz, GPS-hez",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
    },
]

_BAD_HEADERS = [
    {
        "name": "X-Powered-By",
        "desc": "Technológia/verzió kiszivárgás (PHP, ASP.NET verziók)",
        "severity": "MEDIUM",
        "fix": "Távolítsd el: php_flag expose_php Off (php.ini) vagy Header unset X-Powered-By (.htaccess)",
        "impact": "A feltárt technológia verzió célzott CVE-keresést tesz lehetővé",
        "reference": "https://owasp.org/www-project-secure-headers/#x-powered-by",
    },
    {
        "name": "Server",
        "desc": "Szerver szoftver és verzió kiszivárgás (Apache, nginx verziók)",
        "severity": "LOW",
        "fix": "Apache: ServerTokens Prod + ServerSignature Off; nginx: server_tokens off",
        "impact": "Szerver verzió felderítés → célzott exploit kiválasztás",
        "reference": "https://owasp.org/www-project-secure-headers/#server",
    },
    {
        "name": "X-Generator",
        "desc": "CMS / generátor kiszivárgás (WordPress verzió)",
        "severity": "LOW",
        "fix": "WordPress: remove_action('wp_head', 'wp_generator'); a functions.php-ban",
        "impact": "WordPress verzió megerősítés → CVE-alapú célzott támadás",
        "reference": "https://owasp.org/www-project-secure-headers/",
    },
    {
        "name": "X-Pingback",
        "desc": "XML-RPC pingback URL kiszivárgás",
        "severity": "MEDIUM",
        "fix": "WordPress: add_filter('xmlrpc_enabled', '__return_false'); + Header unset X-Pingback",
        "impact": "XML-RPC brute-force és DDoS amplification célpontot fed fel",
        "reference": "https://owasp.org/www-project-secure-headers/",
    },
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

    # Capture raw evidence: all response headers as a readable block
    raw_headers_evidence = "; ".join(f"{k}: {v}" for k, v in hdrs.items())

    results = []
    score = 100

    for chk in _SECURITY_HEADERS:
        if stop_event.is_set():
            break
        val = hdrs.get(chk["name"], "")
        if val:
            emit("line", f"[+] {chk['name']}: {val[:90]}")
            results.append({
                **chk, "status": "PASS", "value": val,
                "evidence": f"Header jelen van a válaszban: {chk['name']}: {val[:200]}",
            })
        else:
            score -= _HDR_SCORE.get(chk["severity"], 5)
            emit("line", f"[!] MISSING [{chk['severity']}] {chk['name']} — {chk['desc']}")
            emit("line", f"    Fix: {chk['fix']}")
            results.append({
                **chk, "status": "FAIL", "value": "",
                "evidence": f"Header hiányzik a válaszból. Kapott fejlécek: {raw_headers_evidence[:400]}",
            })

    emit("line", "")
    for hd in _BAD_HEADERS:
        if stop_event.is_set():
            break
        hname = hd["name"]
        val = hdrs.get(hname, "")
        if val:
            score -= _HDR_SCORE.get(hd["severity"], 5)
            emit("line", f"[!] EXPOSED [{hd['severity']}] {hname}: {val}  ({hd['desc']})")
            results.append({
                **hd, "status": "WARN", "value": val,
                "evidence": f"Szerver visszaküldte: {hname}: {val}",
            })
        else:
            emit("line", f"[+] {hname} not disclosed (good)")
            results.append({**hd, "status": "PASS", "value": "", "evidence": ""})

    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    emit("line", f"\n[*] Header Security Score: {score}/100  (Grade {grade})")
    emit("result", {"type": "headers", "score": score, "grade": grade, "checks": results,
                    "url": r.url, "http": r.status_code})
    return results


# ── 5b. Cookie security checker ───────────────────────────────────────────────

def check_cookies(target, stop_event, emit, opts=None):
    s = _sess(opts)
    emit("line", "[*] Checking cookie security flags…")

    r = _get(s, target, "/")
    if r is None:
        emit("line", "[!] Connection failed")
        emit("result", {"type": "cookies", "score": 100, "checks": []})
        return

    emit("line", f"[i] URL: {r.url}  HTTP {r.status_code}")

    raw_cookies = r.headers.get_all("Set-Cookie") if hasattr(r.headers, "get_all") else []
    # requests merges Set-Cookie into a single key — use the raw response
    raw_set_cookie = []
    for line in r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") else []:
        raw_set_cookie.append(line)
    # fallback: use requests response.cookies + raw header approach
    if not raw_set_cookie:
        raw_set_cookie = r.headers.get("set-cookie", "").split("\n")
        raw_set_cookie = [c.strip() for c in raw_set_cookie if c.strip()]

    # Also collect from cookies jar
    jar_names = [c.name for c in r.cookies]

    if not raw_set_cookie and not jar_names:
        emit("line", "[i] No Set-Cookie headers found on homepage (may require login)")
        emit("result", {"type": "cookies", "score": 100, "checks": [], "note": "No cookies set on homepage"})
        return

    emit("line", f"[i] Found {len(raw_set_cookie) or len(jar_names)} Set-Cookie header(s)\n")

    checks = []
    score = 100
    _COOKIE_SCORE = {"missing_secure": 15, "missing_httponly": 10, "missing_samesite": 8}

    def _parse_cookie_header(raw):
        parts = [p.strip() for p in raw.split(";")]
        name_val = parts[0].split("=", 1)
        name = name_val[0].strip()
        attrs = {p.lower().split("=")[0].strip() for p in parts[1:]}
        samesite_val = ""
        for p in parts[1:]:
            if p.lower().startswith("samesite"):
                samesite_val = p.split("=", 1)[1].strip() if "=" in p else "unset"
        return name, attrs, samesite_val, raw

    for raw in raw_set_cookie:
        if not raw:
            continue
        name, attrs, samesite_val, raw_line = _parse_cookie_header(raw)

        has_secure   = "secure"   in attrs
        has_httponly = "httponly" in attrs
        has_samesite = "samesite" in attrs

        issues = []
        if not has_secure:
            issues.append({"flag": "Secure", "severity": "HIGH",
                           "impact": "Cookie HTTP-n is elküldhető → hálózati lehallgatással ellopható",
                           "fix": "Add Secure flag-et: Set-Cookie: name=value; Secure"})
            score -= _COOKIE_SCORE["missing_secure"]

        if not has_httponly:
            issues.append({"flag": "HttpOnly", "severity": "MEDIUM",
                           "impact": "JavaScript hozzáfér a cookie-hoz → XSS esetén session-lopás lehetséges",
                           "fix": "Add HttpOnly flag-et: Set-Cookie: name=value; HttpOnly"})
            score -= _COOKIE_SCORE["missing_httponly"]

        if not has_samesite:
            issues.append({"flag": "SameSite", "severity": "MEDIUM",
                           "impact": "Cross-site kérések küldhetik a cookie-t → CSRF támadás lehetséges",
                           "fix": "Add SameSite=Strict vagy SameSite=Lax flag-et"})
            score -= _COOKIE_SCORE["missing_samesite"]

        status = "PASS" if not issues else "FAIL"
        samesite_display = samesite_val if has_samesite else "—"

        if issues:
            emit("line", f"[!] Cookie '{name}' — hiányzó flag(ok): {', '.join(i['flag'] for i in issues)}")
            emit("line", f"    Raw: {raw_line[:120]}")
        else:
            emit("line", f"[+] Cookie '{name}' — Secure ✓  HttpOnly ✓  SameSite={samesite_display} ✓")

        checks.append({
            "name": name,
            "status": status,
            "secure": has_secure,
            "httponly": has_httponly,
            "samesite": samesite_display,
            "issues": issues,
            "evidence": f"Set-Cookie: {raw_line[:300]}",
        })

    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    emit("line", f"\n[*] Cookie Security Score: {score}/100  (Grade {grade})")

    fail_count = sum(1 for c in checks if c["status"] == "FAIL")
    if fail_count:
        emit("line", f"[!] {fail_count} cookie(k) biztonsági flag nélkül!")
    else:
        emit("line", "[+] Minden cookie megfelelően konfigurálva")

    emit("result", {"type": "cookies", "score": score, "grade": grade, "checks": checks,
                    "url": r.url})
    return checks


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
    "cookies":      check_cookies,
    "recon":        recon_sitemap,
    "login_finder": login_finder,
}

TOOL_LABELS = {
    "rest_users":   "REST API Users",
    "xmlrpc":       "XML-RPC Test",
    "hardening":    "Hardening Audit",
    "backup":       "Backup Finder",
    "headers":      "Security Headers",
    "cookies":      "Cookie Security",
    "recon":        "Sitemap / Recon",
    "login_finder": "Login Page Finder",
}
