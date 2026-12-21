#!/usr/bin/env python3
"""
CERT Hole -> Telegram bot (interaktywny).

Automatycznie: co 10 min pobiera https://hole.cert.pl/domains/v2/domains.csv, nowe domeny ocenia
przez LLM (Dahl) i wysyła na Telegram (phishing/inne cicho, sklepy z powiadomieniem) z przyciskiem raportu.

Komendy w Telegramie:
  /menu              – menu z przyciskami
  /ostatnie [N]      – N ostatnio dopisanych domen (domyślnie 10, max 100), klik = raport
  /szukaj <fraza>    – domeny zawierające frazę (np. inpost, allegro, olx), klik = raport
  /raport <domena>   – pełny raport o dowolnej domenie (albo po prostu wyślij domenę/link)
  /phishing /sklepy /inne – ostatnio ocenione domeny z danej kategorii
  /stat              – statystyki listy CERT

Tryby:
  python bot.py --once   – jedno sprawdzenie + nasłuch Telegrama przez RUN_TOTAL sekund (GitHub Actions)
  python bot.py          – praca ciągła (VPS)
Wymaga: pip install requests
"""
import csv
import hashlib
import io
import json
import logging
import os
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

import requests

# ================= KONFIGURACJA =================
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
DAHL_API_KEY = os.getenv("DAHL_API_KEY", "")
DAHL_BASE_URL = os.getenv("DAHL_BASE_URL") or "https://inference.dahl.global/v1"
DAHL_MODEL = os.getenv("DAHL_MODEL") or "deepseek-ai/DeepSeek-V4-Flash-0731"  # inne: MiniMaxAI/MiniMax-M2.7, zai-org/GLM-5.3-Flash

CSV_URL = "https://hole.cert.pl/domains/v2/domains.csv"
INTERVAL = int(os.getenv("INTERVAL", "600"))         # co ile sprawdzać listę (tryb ciągły)
RUN_TOTAL = int(os.getenv("RUN_TOTAL", "480"))       # --once: ile sekund nasłuchiwać Telegrama
RUN_BUDGET = int(os.getenv("RUN_BUDGET", "300"))     # max sekund na analizę nowych domen w cyklu
MAX_PER_RUN = int(os.getenv("MAX_PER_RUN", "200"))
WORKERS = int(os.getenv("WORKERS", "4"))
SEND_ON_FIRST_RUN = os.getenv("SEND_ON_FIRST_RUN", "0") == "1"
STATE_DIR = os.getenv("STATE_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "state"))
MAX_RESULTS = 5000
# =================================================

SEEN_FILE = os.path.join(STATE_DIR, "seen_domains.json")
RESULTS_FILE = os.path.join(STATE_DIR, "results.json")
META_FILE = os.path.join(STATE_DIR, "meta.json")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("certbot")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$", re.I)
ICON = {"phishing": "🎣", "sklep": "🛒", "inne": "❔"}

LOCK = threading.RLock()
DOMAINS = {}      # domena -> data wpisu (ISO)
RESULTS = {}      # domena -> {"k","o","m","t"}
META = {"offset": 0}
_hash_index = {}


# ================= STAN =================
def _load(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def _save(path, data):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def save_results():
    with LOCK:
        if len(RESULTS) > MAX_RESULTS:
            for d, _ in sorted(RESULTS.items(), key=lambda kv: kv[1].get("t", 0))[:len(RESULTS) - MAX_RESULTS]:
                RESULTS.pop(d, None)
        _save(RESULTS_FILE, RESULTS)


def h(domain):
    return hashlib.sha1(domain.encode()).hexdigest()[:12]


def by_hash(hid):
    with LOCK:
        if hid not in _hash_index:
            _hash_index.clear()
            for d in list(DOMAINS) + list(RESULTS):
                _hash_index[h(d)] = d
        return _hash_index.get(hid)


# ================= LISTA CERT =================
def fetch_domains():
    r = requests.get(CSV_URL, timeout=60, headers={"User-Agent": UA})
    r.raise_for_status()
    text = r.content.decode("utf-8-sig", errors="replace")
    sample = text[:5000]
    try:
        delim = csv.Sniffer().sniff(sample, delimiters="\t,;").delimiter
    except csv.Error:
        delim = "\t" if "\t" in sample else ","
    rows = list(csv.reader(io.StringIO(text), delimiter=delim))
    if not rows:
        return {}
    header = [x.strip().lower() for x in rows[0]]
    dom_i = next((i for i, x in enumerate(header) if "domen" in x or "domain" in x), None)
    del_i = next((i for i, x in enumerate(header) if "wykre" in x or "delete" in x), None)
    date_i = next((i for i, x in enumerate(header) if "wpisu" in x or "insert" in x), None)
    data = rows[1:] if dom_i is not None else rows
    out = {}
    for row in data:
        cells = [c.strip() for c in row]
        if dom_i is not None and dom_i < len(cells):
            d = cells[dom_i].lower()
        else:
            d = next((c.lower() for c in cells if DOMAIN_RE.match(c)), "")
        if not DOMAIN_RE.match(d):
            continue
        if del_i is not None and del_i < len(cells) and cells[del_i]:
            continue
        out[d] = cells[date_i] if date_i is not None and date_i < len(cells) else ""
    return out


def refresh_domains():
    global DOMAINS
    d = fetch_domains()
    if d:
        with LOCK:
            DOMAINS = d
            _hash_index.clear()
    return d


def latest(n, phrase=None):
    with LOCK:
        items = DOMAINS.items()
        if phrase:
            items = [(d, t) for d, t in items if phrase in d]
        return sorted(items, key=lambda kv: kv[1], reverse=True)[:n]


def _pl_tz():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo("Europe/Warsaw")
    except Exception:
        return timezone.utc


def fmt_date(iso):
    if not iso:
        return "?"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(_pl_tz())
        return dt.strftime("%d.%m %H:%M")
    except ValueError:
        return iso[:16]


# ================= ANALIZA STRONY =================
def fetch_site(domain):
    err = ""
    for scheme in ("https://", "http://"):
        try:
            r = requests.get(scheme + domain, timeout=15, headers={"User-Agent": UA},
                             allow_redirects=True, stream=True)
            raw = r.raw.read(400_000, decode_content=True)
            html = raw.decode(r.encoding or "utf-8", errors="replace")
            title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
            metas = re.findall(r'<meta[^>]+(?:name|property)=["\'](?:description|og:title|og:description)["\'][^>]+content=["\']([^"\']+)', html, re.I)
            body = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", html)
            body = re.sub(r"(?s)<[^>]+>", " ", body)
            body = re.sub(r"\s+", " ", body).strip()
            return {
                "final_url": r.url,
                "redirects": [x.url for x in r.history][:5],
                "status": r.status_code,
                "title": re.sub(r"\s+", " ", title.group(1)).strip()[:200] if title else "",
                "meta": " | ".join(metas)[:500],
                "forms": len(re.findall(r"<form", html, re.I)),
                "password_field": bool(re.search(r'type=["\']password', html, re.I)),
                "card_field": bool(re.search(r"cvv|cvc|card.?number|numer.?karty|cc-number|expiry|data ważności", html, re.I)),
                "blik": bool(re.search(r"\bblik\b", html, re.I)),
                "text": body[:3000],
            }
        except Exception as e:
            err = str(e)[:200]
    return {"error": err}


def resolve_ip(domain):
    try:
        return socket.gethostbyname_ex(domain)[2][:3]
    except Exception:
        return []


def registrable(domain):
    p = domain.split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in {"com", "net", "org", "co", "edu", "gov", "info", "biz", "waw", "gda", "krakow"}:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def rdap(domain):
    try:
        r = requests.get(f"https://rdap.org/domain/{registrable(domain)}", timeout=10, headers={"User-Agent": UA})
        if not r.ok:
            return {}
        j = r.json()
        out = {}
        for ev in j.get("events", []):
            if ev.get("eventAction") == "registration":
                out["created"] = ev.get("eventDate", "")[:10]
        for ent in j.get("entities", []):
            if "registrar" in ent.get("roles", []):
                for item in (ent.get("vcardArray") or [None, []])[1]:
                    if item and item[0] == "fn":
                        out["registrar"] = str(item[3])[:60]
        return out
    except Exception:
        return {}


# ================= LLM =================
CLASSIFY_PROMPT = """Jesteś analitykiem bezpieczeństwa. Domena trafiła na listę ostrzeżeń CERT Polska (hole.cert.pl).
Oceń, czym jest strona. Odpowiedz WYŁĄCZNIE poprawnym JSON:
{"kategoria": "phishing" | "sklep" | "inne",
 "opis": "1-3 krótkie zdania po polsku",
 "podszywa_sie_pod": "marka/instytucja lub pusty string"}

Zasady:
- "phishing": podszywanie pod bank, kuriera (InPost, DPD, DHL, Poczta), OLX/Allegro/Vinted, BLIK, płatności, rząd/mObywatel, energetykę, social media, panele logowania, fałszywe inwestycje/krypto, "dopłaty do przesyłki".
- "sklep": sklep internetowy (często fałszywy) – w opisie napisz co sprzedaje, jaka branża, ewentualnie pod jaką markę się podszywa, ceny/promocje jeśli widać.
- "inne": wszystko inne, strona nie działa, brak treści (oceń wtedy po samej nazwie domeny).

Domena: {domain}
Dane strony: {site}"""

REPORT_PROMPT = """Jesteś analitykiem bezpieczeństwa CERT. Przygotuj krótki raport o domenie dla użytkownika w Polsce.
Odpowiedz WYŁĄCZNIE poprawnym JSON:
{"kategoria": "phishing" | "sklep" | "inne",
 "ryzyko": "niskie" | "średnie" | "wysokie",
 "podszywa_sie_pod": "marka/instytucja lub pusty string",
 "raport": "3-6 zdań po polsku: co jest na stronie, jak działa oszustwo (np. jakie dane wyłudza, co sprzedaje i za ile), na co uważać"}

Kategorie: phishing (wyłudzanie danych logowania/kart/BLIK, fałszywe dopłaty, inwestycje, podszywanie pod instytucje),
sklep (sklep internetowy, zwykle fałszywy), inne (reszta lub brak treści – wtedy oceniaj po nazwie domeny i danych technicznych).

Domena: {domain}
Na liście CERT: {cert}
Dane techniczne: {tech}
Dane strony: {site}"""


def llm_json(prompt, max_tokens=2000):
    r = requests.post(f"{DAHL_BASE_URL}/chat/completions", timeout=120,
                      headers={"Authorization": f"Bearer {DAHL_API_KEY}", "Content-Type": "application/json"},
                      json={"model": DAHL_MODEL, "messages": [{"role": "user", "content": prompt}],
                            "temperature": 0.1, "max_tokens": max_tokens})
    r.raise_for_status()
    content = r.json()["choices"][0]["message"].get("content") or ""
    content = re.sub(r"(?is)<think>.*?</think>", "", content).strip()
    m = re.search(r"\{.*\}", content, re.S)
    try:
        return json.loads(m.group(0)) if m else {"_raw": content}
    except json.JSONDecodeError:
        return {"_raw": content}


def norm_kat(k):
    k = str(k or "inne").lower()
    return k if k in ICON else "inne"


def classify(domain, site):
    res = llm_json(CLASSIFY_PROMPT.replace("{domain}", domain).replace("{site}", json.dumps(site, ensure_ascii=False)))
    return (norm_kat(res.get("kategoria")),
            str(res.get("opis") or res.get("_raw", "")).strip()[:600],
            str(res.get("podszywa_sie_pod") or "")[:100])


def remember(domain, kat, opis, marka):
    with LOCK:
        RESULTS[domain] = {"k": kat, "o": opis, "m": marka, "t": int(time.time())}
        _hash_index[h(domain)] = domain
    save_results()


# ================= TELEGRAM =================
def tg(method, **params):
    for _ in range(5):
        try:
            r = requests.post(f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/{method}", json=params,
                              timeout=params.get("timeout", 0) + 30)
        except requests.RequestException as e:
            log.warning("Telegram %s: %s", method, e)
            time.sleep(3)
            continue
        if r.status_code == 429:
            time.sleep(r.json().get("parameters", {}).get("retry_after", 5) + 1)
            continue
        if not r.ok:
            log.error("Telegram %s %s: %s", method, r.status_code, r.text[:300])
            return None
        return r.json().get("result")
    return None


def send(text, silent=False, kb=None):
    p = {"chat_id": TELEGRAM_CHAT_ID, "text": text, "parse_mode": "HTML",
         "disable_notification": silent, "disable_web_page_preview": True}
    if kb:
        p["reply_markup"] = {"inline_keyboard": kb}
    return tg("sendMessage", **p)


def edit(msg_id, text, kb=None):
    p = {"chat_id": TELEGRAM_CHAT_ID, "message_id": msg_id, "text": text, "parse_mode": "HTML",
         "disable_web_page_preview": True}
    if kb:
        p["reply_markup"] = {"inline_keyboard": kb}
    return tg("editMessageText", **p)


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def defang(d):
    return d.replace(".", "[.]")


def report_btn(domain, label="🔎 Pełny raport"):
    return [{"text": label, "callback_data": "r:" + h(domain)}]


def set_commands():
    tg("setMyCommands", commands=[
        {"command": "menu", "description": "Menu"},
        {"command": "ostatnie", "description": "Ostatnio dopisane domeny, np. /ostatnie 50"},
        {"command": "szukaj", "description": "Szukaj domen, np. /szukaj inpost"},
        {"command": "raport", "description": "Raport o domenie, np. /raport przyklad.pl"},
        {"command": "phishing", "description": "Ostatnie phishingi"},
        {"command": "sklepy", "description": "Ostatnie sklepy"},
        {"command": "stat", "description": "Statystyki"},
    ])


# ================= NOWE DOMENY =================
def handle_new(domain):
    site = fetch_site(domain)
    try:
        kat, opis, marka = classify(domain, site)
    except Exception as e:
        log.warning("LLM błąd dla %s: %s", domain, e)
        kat, opis, marka = "inne", f"(brak oceny LLM: {str(e)[:100]})", ""
    remember(domain, kat, opis, marka)
    lines = [f"{ICON[kat]} <b>{kat.upper()}</b> — <code>{esc(defang(domain))}</code>"]
    if marka:
        lines.append(f"Podszywa się pod: {esc(marka)}")
    if site.get("title"):
        lines.append(f"Tytuł: {esc(site['title'][:120])}")
    if site.get("error"):
        lines.append("Strona: nie odpowiada")
    lines.append(esc(opis))
    send("\n".join(lines), silent=(kat != "sklep"), kb=[report_btn(domain)])
    log.info("%s -> %s", domain, kat)


def process_new(current):
    seen = _load(SEEN_FILE, None)
    if seen is None:
        log.info("Pierwsze uruchomienie: %d domen w bazie", len(current))
        if not SEND_ON_FIRST_RUN:
            _save(SEEN_FILE, sorted(current))
            return
        seen = []
    seen = set(seen)
    new = [d for d, _ in sorted(current.items(), key=lambda kv: kv[1]) if d not in seen][:MAX_PER_RUN]
    log.info("Domen: %d, nowych: %d", len(current), len(new))
    start = time.time()
    batch = WORKERS * 2
    for i in range(0, len(new), batch):
        if time.time() - start > RUN_BUDGET:
            log.info("Limit czasu – pozostałe w następnym cyklu")
            break
        chunk = new[i:i + batch]
        with ThreadPoolExecutor(WORKERS) as ex:
            futs = {ex.submit(handle_new, d): d for d in chunk}
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception as e:
                    log.exception("Błąd przy %s: %s", futs[f], e)
        seen.update(chunk)
        _save(SEEN_FILE, sorted(seen))


def check_cycle():
    try:
        current = refresh_domains()
        if current:
            process_new(current)
        else:
            log.warning("Pusta lista z CSV – pomijam cykl")
    except Exception as e:
        log.exception("Błąd cyklu: %s", e)


# ================= KOMENDY =================
HELP = ("🛡 <b>Bot CERT Hole</b>\n\n"
        "/ostatnie [N] – ostatnio dopisane domeny (klik = raport)\n"
        "/szukaj &lt;fraza&gt; – np. <code>/szukaj inpost</code>\n"
        "/raport &lt;domena&gt; – pełny raport (albo po prostu wyślij domenę lub link)\n"
        "/phishing, /sklepy, /inne – ostatnio ocenione\n"
        "/stat – statystyki listy")


def menu():
    send(HELP, kb=[
        [{"text": "🆕 Ostatnie 10", "callback_data": "l:10"}, {"text": "25", "callback_data": "l:25"},
         {"text": "50", "callback_data": "l:50"}, {"text": "100", "callback_data": "l:100"}],
        [{"text": "🎣 Phishing", "callback_data": "k:phishing"}, {"text": "🛒 Sklepy", "callback_data": "k:sklep"},
         {"text": "❔ Inne", "callback_data": "k:inne"}],
        [{"text": "📊 Statystyki", "callback_data": "s"}],
    ])


def domain_rows(items):
    rows = []
    for d, t in items:
        k = RESULTS.get(d, {}).get("k")
        prefix = ICON[k] + " " if k else ""
        rows.append([{"text": f"{prefix}{d}  ·  {fmt_date(t)}"[:60], "callback_data": "r:" + h(d)}])
    return rows


def send_list(title, items):
    if not items:
        send(title + "\n\nBrak wyników.")
        return
    for i in range(0, len(items), 50):
        part = items[i:i + 50]
        hdr = title if i == 0 else f"{title} (cd. {i + 1}–{i + len(part)})"
        send(hdr + "\n<i>Kliknij domenę, aby dostać raport.</i>", silent=True, kb=domain_rows(part))


def cmd_latest(n):
    try:
        n = max(1, min(int(n), 100))
    except ValueError:
        n = 10
    send_list(f"🆕 <b>{n} ostatnio dopisanych domen</b> (CERT)", latest(n))


def cmd_search(phrase):
    phrase = phrase.strip().lower()
    if len(phrase) < 2:
        send("Podaj frazę, np. <code>/szukaj inpost</code>")
        return
    items = latest(100, phrase)
    with LOCK:
        total = sum(1 for d in DOMAINS if phrase in d)
    send_list(f"🔍 <b>„{esc(phrase)}”</b>: {total} domen na liście, najnowsze {len(items)}", items)


def cmd_category(kat):
    with LOCK:
        items = sorted(((d, r) for d, r in RESULTS.items() if r.get("k") == kat),
                       key=lambda kv: kv[1]["t"], reverse=True)[:30]
    if not items:
        send(f"{ICON[kat]} Brak ocenionych domen w kategorii <b>{kat}</b>.")
        return
    rows = [[{"text": d[:60], "callback_data": "r:" + h(d)}] for d, _ in items]
    send(f"{ICON[kat]} <b>Ostatnie {len(items)} – {kat}</b>\n<i>Kliknij, aby dostać raport.</i>", silent=True, kb=rows)


def cmd_stat():
    now = datetime.now(timezone.utc)
    c24 = c7 = 0
    tlds = {}
    with LOCK:
        for d, t in DOMAINS.items():
            try:
                dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
            except ValueError:
                continue
            if now - dt < timedelta(days=7):
                c7 += 1
                tld = d.rsplit(".", 1)[-1]
                tlds[tld] = tlds.get(tld, 0) + 1
                if now - dt < timedelta(days=1):
                    c24 += 1
        total = len(DOMAINS)
        cats = {k: sum(1 for r in RESULTS.values() if r.get("k") == k) for k in ICON}
    top = ", ".join(f".{t} ({n})" for t, n in sorted(tlds.items(), key=lambda kv: -kv[1])[:5])
    send(f"📊 <b>Lista CERT</b>\nAktywnych domen: <b>{total}</b>\nDopisane 24h: <b>{c24}</b>\nDopisane 7 dni: <b>{c7}</b>\n"
         f"Top TLD (7 dni): {top or '-'}\n\n<b>Ocenione przez bota</b>\n"
         f"🎣 phishing: {cats['phishing']}  🛒 sklepy: {cats['sklep']}  ❔ inne: {cats['inne']}")


def extract_domain(text):
    t = text.strip().lower().replace("[.]", ".").replace("(.)", ".")
    t = re.sub(r"^[a-z]+://", "", t)
    t = re.split(r"[/?#:\s]", t, maxsplit=1)[0].strip(".")
    return t if DOMAIN_RE.match(t) else None


def build_report(domain):
    with LOCK:
        cert_date = DOMAINS.get(domain)
    with ThreadPoolExecutor(3) as ex:
        f_site, f_ip, f_rdap = ex.submit(fetch_site, domain), ex.submit(resolve_ip, domain), ex.submit(rdap, domain)
        site, ips, reg = f_site.result(), f_ip.result(), f_rdap.result()
    cert = f"tak, od {cert_date}" if cert_date else "nie (brak na aktywnej liście)"
    tech = {"ip": ips, **reg}
    res = llm_json(REPORT_PROMPT.replace("{domain}", domain).replace("{cert}", cert)
                   .replace("{tech}", json.dumps(tech, ensure_ascii=False))
                   .replace("{site}", json.dumps(site, ensure_ascii=False)))
    kat = norm_kat(res.get("kategoria"))
    marka = str(res.get("podszywa_sie_pod") or "")[:100]
    opis = str(res.get("raport") or res.get("_raw", "")).strip()[:1500]
    ryzyko = str(res.get("ryzyko") or "?")
    remember(domain, kat, opis[:600], marka)

    risk_icon = {"wysokie": "🔴", "średnie": "🟠", "niskie": "🟢"}.get(ryzyko, "⚪")
    L = [f"🔎 <b>Raport:</b> <code>{esc(defang(domain))}</code>",
         f"{ICON[kat]} Kategoria: <b>{kat}</b>   {risk_icon} Ryzyko: <b>{esc(ryzyko)}</b>"]
    if marka:
        L.append(f"🎭 Podszywa się pod: <b>{esc(marka)}</b>")
    L.append(f"🛡 Lista CERT: {'od ' + fmt_date(cert_date) if cert_date else 'brak na aktywnej liście'}")
    if reg.get("created") or reg.get("registrar"):
        L.append(f"📅 Rejestracja: {esc(reg.get('created', '?'))}"
                 + (f" · {esc(reg['registrar'])}" if reg.get("registrar") else ""))
    L.append(f"🌐 IP: {esc(', '.join(ips)) if ips else 'nie rozwiązuje się'}")
    if site.get("error"):
        L.append("📡 Strona: nie odpowiada")
    else:
        L.append(f"📡 HTTP {site.get('status')}"
                 + (f" → <code>{esc(defang(site['final_url'][:100]))}</code>" if site.get("redirects") else ""))
        if site.get("title"):
            L.append(f"📝 Tytuł: {esc(site['title'][:150])}")
        flags = [n for n, v in (("formularz", site.get("forms")), ("pole hasła", site.get("password_field")),
                                ("dane karty", site.get("card_field")), ("BLIK", site.get("blik"))) if v]
        if flags:
            L.append("⚠️ Na stronie: " + ", ".join(flags))
    L.append("")
    L.append(esc(opis))
    return "\n".join(L)


def cmd_report(domain):
    msg = send(f"⏳ Analizuję <code>{esc(defang(domain))}</code>…", silent=True)
    try:
        text = build_report(domain)
    except Exception as e:
        log.exception("Raport %s: %s", domain, e)
        text = f"❌ Nie udało się przygotować raportu dla <code>{esc(defang(domain))}</code>: {esc(str(e)[:200])}"
    kb = [report_btn(domain, "🔄 Odśwież raport")]
    if msg and edit(msg["message_id"], text, kb):
        return
    send(text, kb=kb)


def on_message(msg):
    if str(msg.get("chat", {}).get("id")) != str(TELEGRAM_CHAT_ID):
        return
    text = (msg.get("text") or "").strip()
    if not text:
        return
    cmd, _, arg = text.partition(" ")
    cmd = cmd.split("@")[0].lower()
    arg = arg.strip()
    if cmd in ("/start", "/help", "/menu", "/pomoc"):
        menu()
    elif cmd == "/ostatnie":
        cmd_latest(arg if arg.isdigit() else 10)
    elif cmd == "/szukaj":
        cmd_search(arg)
    elif cmd in ("/raport", "/sprawdz"):
        d = extract_domain(arg)
        cmd_report(d) if d else send("Podaj domenę, np. <code>/raport przyklad.pl</code>")
    elif cmd == "/phishing":
        cmd_category("phishing")
    elif cmd in ("/sklepy", "/sklep"):
        cmd_category("sklep")
    elif cmd == "/inne":
        cmd_category("inne")
    elif cmd == "/stat":
        cmd_stat()
    else:
        d = extract_domain(text)
        cmd_report(d) if d else menu()


def on_callback(cq):
    tg("answerCallbackQuery", callback_query_id=cq["id"])
    if str(cq.get("message", {}).get("chat", {}).get("id")) != str(TELEGRAM_CHAT_ID):
        return
    kind, _, val = cq.get("data", "").partition(":")
    if kind == "r":
        d = by_hash(val)
        cmd_report(d) if d else send("Nie znalazłem tej domeny (mogła zostać wykreślona z listy).")
    elif kind == "l":
        cmd_latest(val)
    elif kind == "k":
        cmd_category(norm_kat(val))
    elif kind == "s":
        cmd_stat()


def dispatch(update):
    try:
        if "message" in update:
            on_message(update["message"])
        elif "callback_query" in update:
            on_callback(update["callback_query"])
    except Exception as e:
        log.exception("Błąd obsługi update: %s", e)


def poll(pool, timeout):
    res = tg("getUpdates", offset=META["offset"], timeout=max(0, int(timeout)),
             allowed_updates=["message", "callback_query"])
    for u in res or []:
        META["offset"] = u["update_id"] + 1
        pool.submit(dispatch, u)
    if res is None:
        time.sleep(3)


# ================= MAIN =================
def main():
    missing = [k for k, v in {"TELEGRAM_TOKEN": TELEGRAM_TOKEN, "TELEGRAM_CHAT_ID": TELEGRAM_CHAT_ID,
                              "DAHL_API_KEY": DAHL_API_KEY}.items() if not v]
    if missing:
        sys.exit("Brak zmiennych: " + ", ".join(missing))
    os.makedirs(STATE_DIR, exist_ok=True)
    RESULTS.update(_load(RESULTS_FILE, {}))
    META.update(_load(META_FILE, {}))
    once = "--once" in sys.argv
    tg("deleteWebhook")
    set_commands()

    start = time.time()
    pool = ThreadPoolExecutor(3)
    checker = None
    next_check = 0
    while True:
        if time.time() >= next_check and (checker is None or not checker.is_alive()):
            checker = threading.Thread(target=check_cycle, daemon=True)
            checker.start()
            next_check = time.time() + (10 ** 9 if once else INTERVAL)
            time.sleep(5)  # chwila na wczytanie listy przed obsługą komend
        elapsed = time.time() - start
        if once and elapsed > RUN_TOTAL:
            break
        poll(pool, min(25, RUN_TOTAL - elapsed) if once else 25)
        _save(META_FILE, META)

    pool.shutdown(wait=True)
    if checker:
        checker.join()
    tg("getUpdates", offset=META["offset"], timeout=0)  # potwierdź obsłużone
    _save(META_FILE, META)
    save_results()
    log.info("Koniec uruchomienia")


if __name__ == "__main__":
    main()
