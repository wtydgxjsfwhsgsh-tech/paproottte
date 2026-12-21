# CERT Hole → Telegram

Co 10 minut (GitHub Actions) pobiera listę https://hole.cert.pl/domains/v2/domains.csv,
nowe domeny ocenia przez LLM (Dahl) i wysyła na Telegram:
phishing / inne – cicho, sklepy – z powiadomieniem i krótkim opisem.

Sekrety (Settings → Secrets and variables → Actions): `TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID`, `DAHL_API_KEY`.
