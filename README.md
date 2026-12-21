# РГР з дисципліни "Безпека програмного забезпечення" (Варіант 17)

- **Студент:** Сатиренко Ілля Юрійович, група ІП-31 (ФІОТ, каф. ІПІ, КПІ ім. Ігоря Сікорського)
- **Викладач:** д-р філософії, ст. викл. каф. ІПІ Соколовський Владислав Володимирович
- **Об'єкт аудиту:** незмінений upstream `we45/Vulnerable-Flask-App` (гілка `master`, коміт `b6a4f97afd466e83e1f60781494252dec1c37039`)
- **Профіль варіанта:** контроль доступу та IDOR

## Структура проєкту

- `vulnerable_flask_app_before/` - незмінений upstream-код `we45/Vulnerable-Flask-App` у `app/` + `Dockerfile` (Python 2.7) і `docker-compose.yml` з ізольованою мережею `bpz-isolated (internal: true)` та TCP-проксі `alpine/socat`.
- `vulnerable_flask_app_after/` - виправлена версія (Python 3.11, Gunicorn `--preload`, `USER appuser` UID 10001, Reference Monitor JWT HS256, `owner_id` перевірки, `yaml.safe_load`, `defusedxml`, параметризований ORM, `scrypt`, `AuditLog`, маскування `ccn`).
- `security/` - універсальні правила Semgrep (`rules/flask_security_rules.yml`), універсальна конфігурація Gitleaks (`gitleaks_generic.toml`) та `gate.py` (Quality Gate).
- `reports/before/` та `reports/after/` - сирі JSON/TXT звіти `bandit`, `semgrep`, `pip-audit`, `cyclonedx-py`, `gitleaks` та `gate.txt`.
- `evidence/` - PoC-скрипт (`poc_verify.py`), сирі `curl_proofs.txt`, `pytest_*.txt`, `isolation_proof.txt`, `docker_ps.txt` та реальні скріншоти браузера Edge (`screenshots/`).
- `tests/test_regression.py` - 14 регресійних тестів (4 функціональні + 10 безпекових).
- `docs/` - `threat_model.md`, `triage.md`, `dfd.mmd`, `cvss_scores.json`, `diagrams/*.png`, підсумкові `RGR_Variant17_BPZ_2026.docx` та `.pdf`.

## Швидкий запуск (PowerShell)

### 1. Вразлива версія (`before`) та живі перевірки

```powershell
docker compose -f vulnerable_flask_app_before/docker-compose.yml up -d --build
.\.venv\Scripts\python.exe evidence/poc_verify.py --state before
$env:TARGET_STATE = "before"
$env:BASE_URL = "http://127.0.0.1:5050"
.\.venv\Scripts\python.exe -m pytest -v --tb=short tests/test_regression.py
docker compose -f vulnerable_flask_app_before/docker-compose.yml down -v
```

### 2. Виправлена версія (`after`) та регресійні тести

```powershell
Copy-Item .env.example .env -ErrorAction SilentlyContinue
docker compose --env-file .env -f vulnerable_flask_app_after/docker-compose.yml up -d --build
.\.venv\Scripts\python.exe evidence/poc_verify.py --state after
$env:TARGET_STATE = "after"
$env:BASE_URL = "http://127.0.0.1:5050"
.\.venv\Scripts\python.exe -m pytest -v --tb=short tests/test_regression.py
docker compose -f vulnerable_flask_app_after/docker-compose.yml down -v
```

### 3. Перевірка Quality Gate

```powershell
.\.venv\Scripts\python.exe security/gate.py --reports-dir reports/before
.\.venv\Scripts\python.exe security/gate.py --reports-dir reports/after
```

### 4. Повторна генерація діаграм

```powershell
python tools/render_diagrams.py
```

Примітка: файл `.env` не додається до репозиторію (використовуйте `.env.example`). Без `--env-file .env` контейнер `after` генерує ефемерні 256-бітні ключі через `secrets.token_hex(32)` і ділить їх між воркерами Gunicorn завдяки прапору `--preload`.
