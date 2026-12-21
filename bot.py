#!/usr/bin/env python3
"""
CERT Hole -> Telegram bot.
Co 10 min pobiera https://hole.cert.pl/domains/v2/domains.csv, wykrywa nowe domeny,
pobiera stronę, ocenia ją przez LLM (Dahl, API zgodne z OpenAI) i wysyła na Telegram:
  - phishing      -> wiadomość cicha (disable_notification)
  - sklep         -> wiadomość z powiadomieniem + krótki opis sklepu
  - inne/nieznane -> wiadomość cicha
Wymaga: pip install requests
"""
import csv
import io
import json
import os
import re
import sys
import time
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

# ================= KONFIGURACJA =================
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

DAHL_API_KEY = os.getenv("DAHL_API_KEY", "")
DAHL_BASE_URL = os.getenv("DAHL_BASE_URL", "https://inference.dahl.global/v1")
DAHL_MODEL = os.getenv("DAHL_MODEL", "deepseek-ai/DeepSeek-V4-Flash-0731")  # inne: MiniMaxAI/MiniMax-M2.7, zai-org/GLM-5.3-Flash

CSV_URL = "https://hole.cert.pl/domains/v2/domains.csv"
INTERVAL = int(os.getenv("INTERVAL", "600"))        # 10 minut
STATE_FILE = os.getenv("STATE_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "seen_domains.json"))
SEND_ON_FIRST_RUN = os.getenv("SEND_ON_FIRST_RUN", "0") == "1"  # 0 = przy 1. uruchomieniu tylko zapamiętaj listę
MAX_PER_RUN = int(os.getenv("MAX_PER_RUN", "200"))  # limit analiz na jeden cykl
RUN_BUDGET = int(os.getenv("RUN_BUDGET", "420"))     # max sekund analiz na cykl (reszta w kolejnym)
WORKERS = int(os.getenv("WORKERS", "4"))             # równoległe analizy
# =================================================

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("certbot")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$", re.I)


# ---------- stan ----------
def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, encoding="utf-8") as f:
            return set(json.load(f))
    return None


def save_state(seen):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(sorted(seen), f)
    os.replace(tmp, STATE_FILE)


# ---------- CSV ----------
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

    header = [h.strip().lower() for h in rows[0]]
    dom_idx = next((i for i, h in enumerate(header) if "domen" in h or "domain" in h), None)
    del_idx = next((i for i, h in enumerate(header) if "wykre" in h or "delete" in h), None)
    data = rows[1:] if dom_idx is not None else rows

    domains = {}
    for row in data:
        cells = [c.strip() for c in row]
        if dom_idx is not None and dom_idx < len(cells):
            d = cells[dom_idx].lower()
        else:  # fallback: pierwsza komórka wyglądająca na domenę
            d = next((c.lower() for c in cells if DOMAIN_RE.match(c)), "")
        if not DOMAIN_RE.match(d):
            continue
        if del_idx is not None and del_idx < len(cells) and cells[del_idx]:
            continue  # domena wykreślona
        domains[d] = cells
    return domains


# ---------- strona ----------
def fetch_site(domain):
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
            forms = len(re.findall(r"<form", html, re.I))
            pwd = bool(re.search(r'type=["\']password', html, re.I))
            return {
                "final_url": r.url,
                "status": r.status_code,
                "title": (title.group(1).strip() if title else "")[:200],
                "meta": " | ".join(metas)[:500],
                "forms": forms,
                "password_field": pwd,
                "text": body[:3000],
            }
        except Exception as e:
            err = str(e)[:200]
    return {"error": err}


# ---------- LLM ----------
_model_cache = None


def get_model():
    global _model_cache
    if DAHL_MODEL:
        return DAHL_MODEL
    if _model_cache:
        return _model_cache
    r = requests.get(f"{DAHL_BASE_URL}/models", timeout=30,
                     headers={"Authorization": f"Bearer {DAHL_API_KEY}"})
    r.raise_for_status()
    _model_cache = r.json()["data"][0]["id"]
    log.info("Używam modelu: %s", _model_cache)
    return _model_cache


PROMPT = """Jesteś analitykiem bezpieczeństwa. Domena trafiła na listę ostrzeżeń CERT Polska (hole.cert.pl).
Oceń, czym jest strona. Odpowiedz WYŁĄCZNIE poprawnym JSON:
{"kategoria": "phishing" | "sklep" | "inne",
 "opis": "1-3 krótkie zdania po polsku",
 "podszywa_sie_pod": "marka/instytucja lub \\"\\""}

Zasady:
- "phishing": podszywanie pod bank, kuriera (InPost, DPD, DHL, Poczta), OLX/Allegro, BLIK, płatności, rząd/mObywatel, energetykę, social media, panele logowania, fałszywe inwestycje/krypto, "dopłaty do przesyłki".
- "sklep": sklep internetowy (często fałszywy) – w opisie napisz co sprzedaje, jaka branża, ewentualnie podszywa się pod jaką markę, ceny/promocje jeśli widać.
- "inne": wszystko inne, strona nie działa, brak treści (oceń wtedy po samej nazwie domeny).

Domena: {domain}
Dane strony: {site}"""


def classify(domain, site):
    payload = {
        "model": get_model(),
        "messages": [{"role": "user", "content": PROMPT.replace("{domain}", domain)
                      .replace("{site}", json.dumps(site, ensure_ascii=False))}],
        "temperature": 0.1,
        "max_tokens": 2000,
    }
    r = requests.post(f"{DAHL_BASE_URL}/chat/completions", timeout=90, json=payload,
                      headers={"Authorization": f"Bearer {DAHL_API_KEY}", "Content-Type": "application/json"})
    r.raise_for_status()
    content = r.json()["choices"][0]["message"].get("content") or ""
    content = re.sub(r"(?is)<think>.*?</think>", "", content).strip()
    m = re.search(r"\{.*\}", content, re.S)
    try:
        res = json.loads(m.group(0)) if m else {}
    except json.JSONDecodeError:
        res = {}
    kat = str(res.get("kategoria", "inne")).lower()
    if kat not in ("phishing", "sklep", "inne"):
        kat = "inne"
    return kat, str(res.get("opis", content.strip()))[:600], str(res.get("podszywa_sie_pod", ""))[:100]


# ---------- Telegram ----------
def tg_send(text, silent):
    for attempt in range(5):
        r = requests.post(f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage", timeout=30, json={
            "chat_id": TELEGRAM_CHAT_ID,
            "text": text,
            "parse_mode": "HTML",
            "disable_notification": silent,
            "disable_web_page_preview": True,
        })
        if r.status_code == 429:
            time.sleep(r.json().get("parameters", {}).get("retry_after", 5) + 1)
            continue
        if not r.ok:
            log.error("Telegram błąd %s: %s", r.status_code, r.text[:300])
        return r.ok
    return False


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def defang(d):
    return d.replace(".", "[.]")


def handle(domain):
    site = fetch_site(domain)
    try:
        kat, opis, marka = classify(domain, site)
    except Exception as e:
        log.warning("LLM błąd dla %s: %s", domain, e)
        kat, opis, marka = "inne", f"(brak oceny LLM: {str(e)[:100]})", ""

    icon = {"phishing": "🎣", "sklep": "🛒", "inne": "❔"}[kat]
    lines = [f"{icon} <b>{kat.upper()}</b> — <code>{esc(defang(domain))}</code>"]
    if marka:
        lines.append(f"Podszywa się pod: {esc(marka)}")
    if site.get("title"):
        lines.append(f"Tytuł: {esc(site['title'][:120])}")
    if site.get("error"):
        lines.append("Strona: nie odpowiada")
    lines.append(esc(opis))
    silent = kat != "sklep"  # tylko sklepy z powiadomieniem
    tg_send("\n".join(lines), silent)
    log.info("%s -> %s", domain, kat)


# ---------- pętla ----------
def run_once(seen):
    current = fetch_domains()
    if not current:
        log.warning("Pusta lista z CSV – pomijam cykl")
        return seen
    if seen is None:
        log.info("Pierwsze uruchomienie: %d domen w bazie", len(current))
        if not SEND_ON_FIRST_RUN:
            save_state(set(current))
            return set(current)
        seen = set()

    new = [d for d in current if d not in seen][:MAX_PER_RUN]
    log.info("Domen: %d, nowych: %d", len(current), len(new))
    start = time.time()
    batch = WORKERS * 2
    for i in range(0, len(new), batch):
        if time.time() - start > RUN_BUDGET:
            log.info("Limit czasu – pozostałe w następnym cyklu")
            break
        chunk = new[i:i + batch]
        with ThreadPoolExecutor(WORKERS) as ex:
            futs = {ex.submit(handle, d): d for d in chunk}
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception as e:
                    log.exception("Błąd przy %s: %s", futs[f], e)
        seen.update(chunk)
        save_state(seen)
    return seen


def main():
    missing = [k for k, v in {"TELEGRAM_TOKEN": TELEGRAM_TOKEN, "TELEGRAM_CHAT_ID": TELEGRAM_CHAT_ID, "DAHL_API_KEY": DAHL_API_KEY}.items() if not v]
    if missing:
        sys.exit("Brak zmiennych: " + ", ".join(missing))
    seen = load_state()
    once = "--once" in sys.argv
    while True:
        try:
            seen = run_once(seen)
        except Exception as e:
            log.exception("Błąd cyklu: %s", e)
        if once:
            break
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
