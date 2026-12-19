# Тріаж знахідок автоматизованого аналізу захищеності (`lab05_vulnapp_before`)

Загальна кількість спрацювань у стані "ДО" (`lab05_vulnapp_before/`): **51 знахідка**
(`Bandit` - 12, `Semgrep` із власними правилами - 20 [з них 11 стандартних `p/python` + 9 власних shift-left], `pip-audit` - 18 CVE у 4 пакетах, `Gitleaks` - 1).

- **Істинно позитивні (TP):** **47** (92.2%).
- **Хибнопозитивні (FP):** **4** (7.8% від усіх знахідок; **12.5%** серед 32 SAST-знахідок Bandit + Semgrep).

> **Ключовий інсайт аудиту (що бачать стандартні сканери vs ручний аудит):**
> Стандартний `Semgrep (p/python)` (151 правило) виявив технічні вади (`MD5`, `SQLi`, `SSRF`, `subprocess shell=True`), але **не виявив жодної логічної вразливості контролю доступу** (IDOR у `/document/<id>`, відсутній `@admin_required` на `/admin/*`, Path Traversal у `/download`, CSRF у `/profile` та зміні ролі, хардкод `SECRET_KEY`). Їх виявлено моделюванням загроз (STRIDE) та ручним аудитом коду, після чого закріплено **5 власними shift-left правилами** [vulnapp_ac_rules.yml](../security/rules/vulnapp_ac_rules.yml).

## 1. Знахідки SAST (Bandit)

| № | Правило | Файл:рядок | Серйозність | Вердикт | Обґрунтування тріажу | Статус "ПІСЛЯ" |
|---|---------|------------|-------------|---------|----------------------|-----------------|
| B-1 | `B403` (`import pickle`) | `app.py:11` | LOW | **TP** | Імпорт небезпечного модуля `pickle` (В11, `CWE-502`). | **Усунуто** (замінено на `json`) |
| B-2 | `B404` (`import subprocess`) | `app.py:14` | LOW | **TP** | Використання `subprocess` для `/admin/ping` (В13). | **Залишково LOW** (`shell=False`, `/bin/ping`, `ipaddress`, `@admin_required`) |
| B-3 | `B105` (`hardcoded_password_string`) | `app.py:34` | LOW | **TP** | Жорстко закодований `app.secret_key = "bpz-docflow-dev-secret-2026"` (В1, `CWE-798`). | **Усунуто** (`os.environ` / `secrets.token_hex(32)`) |
| B-4 | `B324` (`hashlib` MD5) | `app.py:65` | **HIGH** | **TP** | Хешування паролів MD5 без солі (В4, `CWE-916`). | **Усунуто** (`werkzeug.security` / `scrypt`) |
| B-5 | `B311` (`random.choice`) | `app.py:70` | LOW | **FP** | Некриптографічний вибір кольору UI-бейджа (`AVATAR_COLORS`). | Позначено `# nosec B311` |
| B-6 | `B608` (`hardcoded_sql_expressions`) | `app.py:118` | MEDIUM | **TP** | SQL-ін'єкція через f-рядок у `/login` (В2, `CWE-89`). | **Усунуто** (параметризований SQL `?`) |
| B-7 | `B301` (`pickle.loads`) | `app.py:264` | MEDIUM | **TP** | Небезпечна десеріалізація cookie `prefs` через `pickle.loads` (В11, `CWE-502`). | **Усунуто** (`json.loads`) |
| B-8 | `B602` (`subprocess_popen_with_shell_equals_true`) | `app.py:300` | **HIGH** | **TP** | Ін'єкція команд ОС через `shell=True` у `/admin/ping` (В13, `CWE-78`). | **Усунуто** (`shell=False` + `/bin/ping`, `B607` прибрано, лишилось лише LOW `B603`) |
| B-9 | `B104` (`hardcoded_bind_all_interfaces`) | `app.py:311` | MEDIUM | **FP** | Контейнерна прив'язка `0.0.0.0:5000`, ізольована мапінгом `127.0.0.1:8080`. | **Усунуто** (`gunicorn` + `127.0.0.1`) |
| B-10 | `B104` (`hardcoded_bind_all_interfaces`) | `internal.py:30` | MEDIUM | **FP** | Внутрішня служба в мережі `bpz-isolated` (`internal: true`) без портів на хост. | Позначено `# nosec B104` |
| B-11 | `B108` (`hardcoded_tmp_directory`) | `seed.py:8` | MEDIUM | **TP** | БД у спільному каталозі `/tmp/docflow.db` (`CWE-377`). | **Усунуто** (`/app/data/docflow.db`) |
| B-12 | `B324` (`hashlib` MD5) | `seed.py:14` | **HIGH** | **TP** | Початкове хешування паролів MD5 без солі у `seed.py` (В4, `CWE-916`). | **Усунуто** (`scrypt`) |

## 2. Знахідки SAST (Semgrep: стандартні `p/python` + 5 власних shift-left правил)

| № | Правило | Джерело | Файл:рядок | Серйозність | Вердикт | Статус "ПІСЛЯ" |
|---|---------|---------|------------|-------------|---------|-----------------|
| S-1, S-2 | `insecure-hash-algorithm-md5`, `md5-used-as-password` | `p/python` | `app.py:65` | WARNING | **TP** | **Усунуто** |
| S-3 | `tainted-sql-string` | `p/python` | `app.py:118` | ERROR | **TP** | **Усунуто** |
| S-4, S-5 | `ssrf-injection-requests`, `ssrf-requests` | `p/python` | `app.py:249, 253` | ERROR | **TP** | **Усунуто** (білий список фіксованих HTTPS URL `ALLOWED_FETCH_URLS`) |
| S-6..S-8 | `subprocess-injection`, `dangerous-subprocess-use`, `subprocess-shell-true` | `p/python` | `app.py:298-300` | ERROR | **TP** | **Усунуто** (`ipaddress` + `shell=False` + `/bin/ping`) |
| S-9 | `avoid_app_run_with_bad_host` | `p/python` | `app.py:311` | WARNING | **FP** | **Усунуто** (`gunicorn` + `127.0.0.1`) |
| S-10, S-11 | `insecure-hash-algorithm-md5`, `md5-used-as-password` | `p/python` | `seed.py:14` | WARNING | **TP** | **Усунуто** |
| C-1 | `vulnapp-hardcoded-secret-key` | власне (shift-left) | `app.py:34` | ERROR | **TP** | **Усунуто** |
| C-2, C-3 | `vulnapp-idor-document-query` | власне (shift-left) | `app.py:155, 168` | ERROR | **TP** | **Усунуто** (`@login_required` + `_authorize_document`) |
| C-4, C-5 | `vulnapp-missing-csrf-check` | власне (shift-left) | `app.py:209, 283` | ERROR | **TP** | **Усунуто** (`_verify_csrf()` на `/profile` і зміні ролі) |
| C-6 | `vulnapp-path-join-download` | власне (shift-left) | `app.py:237` | ERROR | **TP** | **Усунуто** |
| C-7..C-9 | `vulnapp-missing-admin-decorator` | власне (shift-left) | `app.py:273, 283, 294` | ERROR | **TP** | **Усунуто** |

## 3. SCA (`pip-audit`) та Secrets (`Gitleaks`)

*Примітка: JSON-звіт `pip-audit` містить ідентифікатори `PYSEC` та аліаси `CVE`/`GHSA` без числової оцінки CVSS; рівні серйозності нижче наведено за відповідними бюлетенями NVD/GHSA.*

| Інструмент | Ідентифікатор / Пакет | Кількість / Місце | Вердикт | Статус "ПІСЛЯ" |
|------------|-----------------------|-------------------|---------|-----------------|
| `pip-audit` | `Flask==2.2.4` | 2 CVE (`CVE-2023-30861`, `CVE-2026-27205`) | **TP** | **Усунуто** (`Flask==3.1.3`, 0 CVE) |
| `pip-audit` | `Werkzeug==2.2.3` | 8 CVE (у т.ч. `CVE-2023-46136`, `CVE-2026-102598`) | **TP** | **Усунуто** (`Werkzeug==3.1.9`, 0 CVE) |
| `pip-audit` | `Jinja2==3.1.2` | 5 CVE (`CVE-2024-22195`, `CVE-2024-34064`, ін.) | **TP** | **Усунуто** (`Jinja2==3.1.6`, 0 CVE) |
| `pip-audit` | `requests==2.31.0` | 3 CVE (`CVE-2024-35195`, `CVE-2024-47081`, `CVE-2026-25645`) | **TP** | **Усунуто** (`requests==2.33.1`, 0 CVE) |
| `Gitleaks` | `vulnapp-hardcoded-secret` | `lab05_vulnapp_before/app.py:34` (`bpz-docflow-dev-secret-2026`) | **TP** | **Усунуто** (0 секретів) |

*Примітка про прогін після виправлення:* у `reports/after/bandit.json` лишилось лише **2** інформаційні знахідки рівня `LOW` (`B404` та `B603` - `B607` усунено явним шляхом `/bin/ping`), 0 HIGH та 0 MEDIUM; `Semgrep` (стандартний `p/python` і з 5 власними правилами) - **0 знахідок**; `pip-audit` - **0 CVE**; `Gitleaks` - **0 секретів**; `Quality gate` - **exit code 0 (`Quality gate: пройдено`)**.
