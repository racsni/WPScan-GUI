# WPScan GUI

WordPress biztonsági szkenner grafikus felület — Flask + SocketIO alapon, élő terminal outputtal, automatikus riport generálással és fejlett pentest funkciókkal.

**Készítette: Mocsári Richárd | Made by MRX**

---

## Funkciók

- **Élő scan output** — valósidejű terminal nézet, szín-kódolt sorokkal
- **Állapotjelző progress bar** — mutatja a scan aktuális fázisát (version detection, plugin enum, stb.)
- **4 scan mód** — Quick / Standard / Full / Aggressive
- **Riport export** — JSON, HTML (dark theme), PDF (reportlab)
- **CVE deeplink** — minden sebezhetőségnél kattintható NVD + WPScan link
- **Vulnerability Dashboard** — Chart.js donut grafikonok (core/plugin/theme bontásban)
- **Scan összehasonlítás (Diff)** — két scan eredményének összehasonlítása
- **Batch scan** — több domain egymás utáni automatikus szkennelése
- **Brute force** — beépített jelszó feltörés (wpscan + rockyou.txt)
- **Ütemező** — once / daily / weekly scan ütemezés (APScheduler)
- **WPScan DB frissítés** — gombnyomásra, élő outputtal
- **API token tárolás** — localStorage alapú, böngészőben marad
- **Start / Stop / Restart** — bash scriptek a szerver kezeléséhez

---

## Telepítés

### Követelmények

- Python 3.9+
- [WPScan](https://github.com/wpscanteam/wpscan) (`gem install wpscan`)

### Python csomagok

```bash
pip install -r requirements.txt
```

### Indítás

```bash
bash start.sh
```

Az alkalmazás automatikusan keres egy szabad portot (5100-tól) és kiírja a pontos URL-t:

```
[✓] Started — PID 12345 — http://localhost:5100
```

### Stop / Restart

```bash
bash stop.sh
bash restart.sh
```

---

## Scan módok

| Mód | WPScan flags | Leírás |
|-----|-------------|--------|
| Quick | — | WP verzió + CVE ellenőrzés |
| Standard | `--enumerate p,t,u` | Passzív plugin/theme/user felsorolás |
| Full | `--enumerate ap,at,u` | Összes plugin+theme (mixed detection) |
| Aggressive | `--enumerate ap,at,u,tt,cb,dbe --plugins-detection aggressive` | Maximum felderítés |

---

## Advanced Options

| Opció | WPScan flag | Mikor kell |
|-------|------------|-----------|
| Ignore TLS/SSL errors | `--disable-tls-checks` | Lejárt vagy self-signed cert |
| Force scan | `--force` | Ha a site nem ismeri el magát WordPress-ként |
| Random User-Agent | `--random-user-agent` | Fingerprint rotálás |

---

## Projekt struktúra

```
WPScan-GUI/
├── app.py              # Flask + SocketIO backend
├── requirements.txt    # Python függőségek
├── start.sh            # Szerver indítás (háttérben)
├── stop.sh             # Szerver leállítás
├── restart.sh          # Stop + Start
├── templates/
│   └── index.html      # Bootstrap 5 dark UI
├── static/
│   ├── css/style.css   # Dark GitHub stílusú CSS
│   └── js/app.js       # Frontend logika (Socket.IO, Chart.js)
└── reports/            # Generált riportok (gitignore-ban)
```

---

## API végpontok

| Endpoint | Metódus | Leírás |
|----------|---------|--------|
| `/api/scan/start` | POST | Scan indítása |
| `/api/scan/<id>/stop` | POST | Scan leállítása |
| `/api/history` | GET | Scan előzmények |
| `/api/reports/<id>/json` | GET | JSON riport letöltés |
| `/api/reports/<id>/html` | GET | HTML riport letöltés |
| `/api/reports/<id>/pdf` | GET | PDF riport letöltés |
| `/api/diff/<id1>/<id2>` | GET | Két scan összehasonlítása |
| `/api/scan/batch` | POST | Batch scan indítása |
| `/api/bruteforce/start` | POST | Brute force indítása |
| `/api/bruteforce/<id>/stop` | POST | Brute force leállítása |
| `/api/wpscan/update` | POST | WPScan DB frissítés |
| `/api/scheduler/jobs` | GET/POST | Ütemezett job lista / létrehozás |
| `/api/scheduler/jobs/<id>` | DELETE | Job törlése |

---

## WPScan API Token

A [wpscan.com](https://wpscan.com) fiókból igényelhető ingyenes API token a sebezhetőségi adatbázis eléréséhez. A felületen az "API Token" mezőbe beírva automatikusan elmenti a böngésző localStorage-ba.

---

## Licenc

MIT — szabad felhasználás, módosítás, terjesztés.
