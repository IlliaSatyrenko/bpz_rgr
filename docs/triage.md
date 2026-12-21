# Тріаж результатів SAST, SCA та сканування секретів (we45/Vulnerable-Flask-App)

- **Варіант:** 17 (профіль "контроль доступу та IDOR")
- **Об'єкт:** незмінений upstream `we45/Vulnerable-Flask-App` (коміт `b6a4f97afd466e83e1f60781494252dec1c37039`)
- **Інструментарій:** контейнер `rgr-scanner:latest` (Bandit 1.7.10, Semgrep 1.86.0 з `--no-git-ignore`, pip-audit, CycloneDX, Gitleaks)

## 1. Зведене порівняння результатів (До vs Після)

| Інструмент / метрика | `before` | `after` | Зміна |
| :--- | :---: | :---: | :---: |
| Bandit (усього / HIGH / MED / LOW) | 9 (1 / 2 / 6) | 0 (0 / 0 / 0) | -100% |
| Semgrep default (`p/python`) | 5 (1 ERROR, 4 WARN) | 0 | -100% |
| Semgrep (`p/python` + 5 універсальних правил) | 14 (10 ERROR, 4 WARN) | 0 | -100% |
| Gitleaks default rules | 0 (False Negatives!) | 0 | Аналіз нижче |
| Gitleaks generic config (`gitleaks_generic.toml`) | 4 | 0 | -100% |
| `pip-audit` (CVE / вразливі пакети) | 89 / 14 | 0 / 0 | -100% |
| Quality Gate (`security/gate.py`) | FAILED (exit 1) | PASSED (exit 0) | Пройдено |

## 2. Тріаж знахідок Bandit (`before` -> 9, `after` -> 0)

| Рядок | Код | Рівень | Опис | Вердикт | Виправлення в `after` |
| :---: | :---: | :---: | :--- | :---: | :--- |
| 26 | B105 | LOW | Жорсткий секрет `'secret'` (`SECRET_KEY_HMAC`) | TP (VULN-03) | `os.environ` / `secrets.token_hex(32)` |
| 27 | B105 | LOW | Жорсткий секрет `'am0r3C0mpl3xK3y'` | TP | Видалено невикористаний ключ |
| 28 | B105 | LOW | Жорсткий `app.secret_key` | TP | `FLASK_SECRET_KEY` / `token_hex(32)` |
| 63 | B105 | LOW | Жорсткий пароль `'admin123'` | TP | `.env` / випадковий пароль + `scrypt` |
| 141 | B324 | HIGH | Слабкий хеш `hashlib.md5(password)` | TP | `generate_password_hash(..., method='scrypt')` |
| 261 | B608 | MEDIUM | Форматування SQL `%s` у `/search` | TP (VULN-05) | Параметризований ORM `Customer.query.filter_by` |
| 295 | B311 | LOW | `random.randint(1, 100)` для імені файлу DOCX | TP | `secrets.token_hex(8)` + `secure_filename` |
| 319 | B311 | LOW | `random.randint(1, 100)` для імені файлу YAML | TP | `secrets.token_hex(8)` + `secure_filename` |
| 329 | B506 | MEDIUM | Небезпечний `yaml.load(y)` | TP (VULN-04) | `yaml.safe_load(raw)` + `@admin_required` |

## 3. Тріаж Semgrep (стандартний набір + 5 універсальних правил)

Правила у `security/rules/flask_security_rules.yml` не містять жодних літералів, маршрутів або назв допоміжних функцій конкретно цього застосунку - вони універсальні для будь-якого Flask-проєкту. Прапор `--no-git-ignore` гарантує сканування всіх файлів незалежно від індексу Git.

| Рядок | Рівень | Правило | Категорія | Вердикт |
| :---: | :---: | :--- | :--- | :---: |
| 26 | ERROR | `security.rules.flask-hardcoded-secret-config` | Generic (CWE-798) | TP |
| 27 | ERROR | `security.rules.flask-hardcoded-secret-config` | Generic (CWE-798) | TP |
| 28 | ERROR | `security.rules.flask-hardcoded-secret-config` | Generic (CWE-798) | TP |
| 97 | ERROR | `security.rules.flask-jwt-verify-disabled` | Generic (CWE-347) | TP |
| 103 | WARNING | `python.django.security.injection.raw-html-format.raw-html-format` | Default p/python (дублікат для HTML) | TP |
| 103 | WARNING | `python.flask.security.injection.raw-html-concat.raw-html-format` | Default p/python (CWE-79/1336) | TP |
| 103 | ERROR | `security.rules.flask-ssti-render-template-string` | Generic (CWE-1336) | TP |
| 141 | WARNING | `python.lang.security.audit.md5-used-as-password.md5-used-as-password` | Default p/python (CWE-327) | TP |
| 141 | WARNING | `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` | Default p/python (CWE-327) | TP |
| 196 | ERROR | `security.rules.flask-orm-idor-query-get` | Generic (CWE-639) | TP |
| 221 | ERROR | `security.rules.flask-orm-idor-query-get` | Generic (CWE-639) | TP |
| 261 | ERROR | `python.flask.security.injection.tainted-sql-string.tainted-sql-string` | Default p/python (CWE-89) | TP |
| 271 | ERROR | `security.rules.flask-ssti-render-template-string` | Generic (CWE-1336) | TP |
| 329 | ERROR | `security.rules.flask-unsafe-yaml-load` | Generic (CWE-502) | TP |

На виправленій версії `vulnerable_flask_app_after/app/` обидва запуски (`p/python` та `p/python + rules/`) повернули **0 знахідок** і **0 помилок парсингу**.

## 4. Аналіз хибнонегативних результатів (False Negatives) стандартного Gitleaks

Запуск `gitleaks detect --no-git` із **стандартним набором правил** на незміненому `vulnerable_flask_app_before/app/` повернув **0 знахідок (`[]`)**. Це класичний приклад **False Negatives (FN)** з трьох причин:

1. **Відсутність префіксів постачальників:** стандартні правила Gitleaks орієнтовані на ключі з упізнаваною структурою (`AKIA...`, `ghp_...`, `sk-...`, приватні блоки `BEGIN RSA PRIVATE KEY`). Звичайні рядки Flask-конфігурації під них не підпадають.
2. **Низька ентропія та коротка довжина:** `'secret'` (ентропія ~2.25 біт/символ), `'admin123'` (3.0) та `'am0r3C0mpl3xK3y'` (3.41) не проходять типові пороги ентропії.
3. **Контекст присвоєння:** пароль `'admin123'` задається через властивість `user.password = '...'` (`app.py:63`), а ключі JWT/Flask - через `app.config['SECRET_KEY_HMAC'] = '...'` (`app.py:26-27`) і `app.secret_key = '...'` (`app.py:28`).

Для усунення пропусків без прив'язки до відомих рядків створено універсальну конфігурацію `security/gitleaks_generic.toml` (`[extend] useDefault = true` + 2 загальні регулярні вирази для `secret_key*`/`jwt_secret*` та `.password = '...'`). Результат:

- `vulnerable_flask_app_before`: **4 знахідки** (`app.py:26, 27, 28, 63` - усі TP);
- `vulnerable_flask_app_after`: **0 знахідок** (усі секрети винесено в `.env` / `secrets.token_hex(32)`).

## 5. Повний тріаж досяжності `pip-audit` (89 CVE у 14 пакетах `before`)

Замість одного вердикту TP на пакет виконано поштучний аналіз досяжності всіх **89 advisory**: **24** прямо досяжних (TP - Reachable), **45** умовно-недосяжних (імпортований пакет, але проблемна функція або ОС не використовуються) та **20** повністю недосяжних у **5 мертвих залежностях** (`certifi`, `gevent`, `idna`, `requests`, `urllib3`, які взагалі не імпортуються у `vulnerable_flask_app_before/app/`). Додатково `MySQL-python==1.2.5` також не використовується (застосунок працює лише з SQLite).

### 5.1. Зведення за пакетами

| Пакет (before) | Усього | Прямо досяжні | Умовно-недосяжні | Недосяжні (мертві) | Дія в `after` |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `certifi==2017.4.17` | 1 | 0 | 0 | 1 | Видалено (не використовується) |
| `flask==0.12.2` | 4 | 2 | 2 | 0 | Оновлено до `3.1.3` |
| `gevent==1.2.2` | 1 | 0 | 0 | 1 | Видалено (не використовується) |
| `idna==2.5` | 2 | 0 | 0 | 2 | Видалено (не використовується) |
| `jinja2==2.9.6` | 6 | 0 | 6 | 0 | Оновлено до `3.1.6` |
| `lxml==4.2.1` | 6 | 1 | 5 | 0 | Оновлено до `6.1.0` |
| `pyjwt==1.5.2` | 12 | 3 | 9 | 0 | Оновлено до `2.15.1` |
| `python-docx==0.8.5` | 1 | 1 | 0 | 0 | Оновлено до `1.1.2` |
| `pyyaml==3.12` | 2 | 2 | 0 | 0 | Оновлено до `6.0.2` |
| `requests==2.18.1` | 5 | 0 | 0 | 5 | Видалено (не використовується) |
| `sqlalchemy==1.1.11` | 2 | 0 | 2 | 0 | Оновлено до `2.0.38` |
| `tornado==4.5.1` | 24 | 13 | 11 | 0 | Видалено (не використовується) |
| `urllib3==1.21.1` | 11 | 0 | 0 | 11 | Видалено (не використовується) |
| `werkzeug==0.14.1` | 12 | 2 | 10 | 0 | Оновлено до `3.1.9` |

### 5.2. Повна таблиця всіх 89 advisory (поштучна досяжність)

| Пакет | ID | Aliases | Fix | Рівень досяжності | Вердикт | Обґрунтування |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `certifi==2017.4.17` | `PYSEC-2023-135` | GHSA-xqr8-7jwr-rhp7, CVE-2023-37920 | 2023.7.22 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет certifi не імпортується у vulnerable_flask_app_before/app/ |
| `flask==0.12.2` | `PYSEC-2019-179` | GHSA-5wv5-4vpf-pj6m, CVE-2019-1010083 | 1.0 | Прямо досяжна | TP (Reachable) | Досяжно через обробку JSON у /login, /register/*, /fetch/customer, /search |
| `flask==0.12.2` | `PYSEC-2018-66` | CVE-2018-1000656, GHSA-562c-5r94-xh97 | 0.12.3 | Прямо досяжна | TP (Reachable) | Досяжно через обробку JSON у /login, /register/*, /fetch/customer, /search |
| `flask==0.12.2` | `PYSEC-2023-62` | CVE-2023-30861, GHSA-m2qf-hxjv-5gpq | 2.2.5, 2.3.2 | Умовно-недосяжна | Low / Unreachable path | Flask session cookie не використовується (автентифікація через JWT) |
| `flask==0.12.2` | `PYSEC-2026-2151` | GHSA-68rp-wp8r-4726, CVE-2026-27205 | 3.1.3 | Умовно-недосяжна | Low / Unreachable path | Flask session не використовується (лише імпортовано в app.py:1) |
| `gevent==1.2.2` | `PYSEC-2023-177` | CVE-2023-41419, GHSA-x7m3-jprg-wc5g | 23.9.0 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет gevent не імпортується у vulnerable_flask_app_before/app/ |
| `idna==2.5` | `PYSEC-2024-60` | GHSA-jjg7-2v4v-x38h, CVE-2024-3651 | 3.7 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет idna не імпортується у vulnerable_flask_app_before/app/ |
| `idna==2.5` | `PYSEC-2026-215` | GHSA-65pc-fj4g-8rjx, CVE-2026-45409 | 3.15 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет idna не імпортується у vulnerable_flask_app_before/app/ |
| `jinja2==2.9.6` | `PYSEC-2021-66` | CVE-2020-28493, GHSA-g3rq-g295-4j3m | 2.11.3 | Умовно-недосяжна | Low / Unreachable path | Фільтр urlize не використовується у шаблонах (ReDoS недосяжний) |
| `jinja2==2.9.6` | `PYSEC-2019-217` | CVE-2019-10906, GHSA-462w-v97r-4m45 | 2.10.1 | Умовно-недосяжна | Low / Unreachable path | SandboxedEnvironment не використовується (пряма SSTI врахована як VULN-06) |
| `jinja2==2.9.6` | `PYSEC-2026-1473` | CVE-2024-22195, GHSA-h5c8-rqwp-cp95 | 3.1.3 | Умовно-недосяжна | Low / Unreachable path | Фільтр xmlattr не використовується у шаблонах |
| `jinja2==2.9.6` | `PYSEC-2026-1471` | CVE-2025-27516, GHSA-cpwx-vrp4-4pq7 | 3.1.6 | Умовно-недосяжна | Low / Unreachable path | SandboxedEnvironment / |attr не використовується |
| `jinja2==2.9.6` | `PYSEC-2026-1474` | GHSA-h75v-3vvj-5mfj, CVE-2024-34064 | 3.1.4 | Умовно-недосяжна | Low / Unreachable path | Фільтр xmlattr не використовується у шаблонах |
| `jinja2==2.9.6` | `PYSEC-2026-1475` | GHSA-q2x7-8rv6-6q7h, CVE-2024-56326 | 3.1.5 | Умовно-недосяжна | Low / Unreachable path | SandboxedEnvironment не використовується |
| `lxml==4.2.1` | `PYSEC-2021-19` | GHSA-jq4v-f5q6-mjqq, CVE-2021-28957 | 4.6.3 | Умовно-недосяжна | Low / Unreachable path | Модуль lxml.html.clean не імпортується |
| `lxml==4.2.1` | `PYSEC-2018-12` | GHSA-xp26-p53h-6h2p, CVE-2018-19787 | 4.2.5 | Умовно-недосяжна | Low / Unreachable path | Модуль lxml.html.clean не імпортується |
| `lxml==4.2.1` | `PYSEC-2020-62` | CVE-2020-27783, GHSA-pgww-xf46-h92r | 4.6.2 | Умовно-недосяжна | Low / Unreachable path | Модуль lxml.html.clean не імпортується |
| `lxml==4.2.1` | `PYSEC-2021-852` | CVE-2021-43818, GHSA-55x5-fj6c-h6m8 | 4.6.5 | Умовно-недосяжна | Low / Unreachable path | Модуль lxml.html.clean не імпортується |
| `lxml==4.2.1` | `PYSEC-2022-230` | GHSA-wrxv-2j5q-m38w, CVE-2022-2309 | 4.9.1 | Умовно-недосяжна | Low / Unreachable path | Функція iterparse/make_element з проблемним шляхом не викликається |
| `lxml==4.2.1` | `PYSEC-2026-87` | CVE-2026-41066, GHSA-vfmq-68hx-4jfw | 6.1.0 | Прямо досяжна | TP (Reachable) | Транзитивно досяжно через python-docx при розборі XML у .docx (XXE) |
| `pyjwt==1.5.2` | `PYSEC-2022-202` | GHSA-ffqj-6fqr-9h24, CVE-2022-29217 | 2.4.0 | Умовно-недосяжна | Low / Unreachable path | Key confusion PEM/HMAC не стосується режиму HS256 зі строковим ключем |
| `pyjwt==1.5.2` | `PYSEC-2026-120` | CVE-2026-32597, GHSA-752w-5fwx-jx9f | 2.12.0 | Прямо досяжна | TP (Reachable) | Досяжно у jwt.decode() (app.py:86,97): відсутня валідація crit header |
| `pyjwt==1.5.2` | `PYSEC-2025-183` | CVE-2025-45768 | немає (disputed) | Прямо досяжна | TP (Reachable) | Оспорюваний advisory (слабкий ключ HMAC); релевантний, бо app.py:26 задає 'secret' |
| `pyjwt==1.5.2` | `PYSEC-2026-179` | CVE-2026-48526, GHSA-xgmm-8j9v-c9wx | 2.13.0 | Умовно-недосяжна | Low / Unreachable path | Асиметричні/JWK ключі не використовуються (лише HS256) |
| `pyjwt==1.5.2` | `PYSEC-2026-175` | CVE-2026-48522, GHSA-993g-76c3-p5m4 | 2.13.0 | Умовно-недосяжна | Low / Unreachable path | PyJWKClient / JWKS не використовується |
| `pyjwt==1.5.2` | `PYSEC-2026-177` | GHSA-fhv5-28vv-h8m8, CVE-2026-48524 | 2.13.0 | Умовно-недосяжна | Low / Unreachable path | PyJWKClient / JWKS не використовується |
| `pyjwt==1.5.2` | `PYSEC-2026-4145` | CVE-2026-102268, GHSA-ffc3-869f-jxw9 | 2.14.0 | Умовно-недосяжна | Low / Unreachable path | Асиметричний PEM-ключ і змішаний allow-list не використовуються |
| `pyjwt==1.5.2` | `PYSEC-2026-4140` | GHSA-2gx3-rcp4-g85q, CVE-2026-101917 | 2.14.0 | Умовно-недосяжна | Low / Unreachable path | PyJWKClient / JWKS не використовується |
| `pyjwt==1.5.2` | `PYSEC-2026-4144` | GHSA-9v7f-9g4p-ffgj, CVE-2026-102267 | 2.14.0 | Умовно-недосяжна | Low / Unreachable path | PyJWKClient / JWKS не використовується |
| `pyjwt==1.5.2` | `PYSEC-2026-4148` | GHSA-jwrc-g2q2-pq5p, CVE-2026-102270 | 2.14.0 | Умовно-недосяжна | Low / Unreachable path | is_pem_format не викликається (немає PEM-ключів від клієнта) |
| `pyjwt==1.5.2` | `PYSEC-2026-4147` | CVE-2026-102269, GHSA-hxm8-2xgr-2p9m | 2.14.0 | Прямо досяжна | TP (Reachable) | Досяжно у jwt.decode() (app.py:86): приймає неканонічні символи у підписі JWS |
| `pyjwt==1.5.2` | `GHSA-pxh4-856f-4h89` | - | 2.14.0 | Умовно-недосяжна | Low / Unreachable path | HMACAlgorithm.from_jwk не викликається (JWKS відсутній) |
| `python-docx==0.8.5` | `PYSEC-2016-21` | CVE-2016-5851, GHSA-34wj-p5jm-2p96 | 0.8.6 | Прямо досяжна | TP (Reachable) | Прямо досяжно у Document(file_path) на /xxe_uploader (app.py:301, XXE) |
| `pyyaml==3.12` | `PYSEC-2018-49` | CVE-2017-18342, GHSA-rprw-h62v-c2w7 | 5.1 | Прямо досяжна | TP (Reachable) | Прямо досяжно у yaml.load() (app.py:329); підтверджено PoC VULN-04 (RCE) |
| `pyyaml==3.12` | `PYSEC-2021-142` | CVE-2020-14343, GHSA-8q59-q68h-6hv4 | 5.4 | Прямо досяжна | TP (Reachable) | Прямо досяжно у yaml.load() (app.py:329); дозволяє RCE через YAML-теги |
| `requests==2.18.1` | `PYSEC-2018-28` | GHSA-x84v-xcm2-53pg, CVE-2018-18074 | 2.20.0 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет requests не імпортується у vulnerable_flask_app_before/app/ |
| `requests==2.18.1` | `PYSEC-2023-74` | CVE-2023-32681, GHSA-j8r2-6x86-q33q | 2.31.0 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет requests не імпортується у vulnerable_flask_app_before/app/ |
| `requests==2.18.1` | `PYSEC-2026-1873` | CVE-2024-35195, GHSA-9wx4-h78v-vm56 | 2.32.0 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет requests не імпортується у vulnerable_flask_app_before/app/ |
| `requests==2.18.1` | `PYSEC-2026-1872` | CVE-2024-47081, GHSA-9hjg-9r4m-mvj7 | 2.32.4 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет requests не імпортується у vulnerable_flask_app_before/app/ |
| `requests==2.18.1` | `PYSEC-2026-2275` | GHSA-gc5v-m9x4-r6x2, CVE-2026-25645 | 2.33.0 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет requests не імпортується у vulnerable_flask_app_before/app/ |
| `sqlalchemy==1.1.11` | `PYSEC-2019-124` | CVE-2019-7548, GHSA-38fc-9xqv-7f7q | 1.2.18 | Умовно-недосяжна | Low / Unreachable path | group_by не передається від користувача (прямий SQLi враховано як VULN-05) |
| `sqlalchemy==1.1.11` | `PYSEC-2019-123` | CVE-2019-7164, GHSA-887w-45rq-vxgf | 1.3.0b3 | Умовно-недосяжна | Low / Unreachable path | order_by не передається від користувача (прямий SQLi враховано як VULN-05) |
| `tornado==4.5.1` | `PYSEC-2023-75` | GHSA-hj3f-6gcp-jg8j, CVE-2023-28370 | 6.3.2 | Умовно-недосяжна | Low / Unreachable path | tornado.web.RedirectHandler не використовується (роутинг Flask) |
| `tornado==4.5.1` | `PYSEC-2026-140` | CVE-2026-31958, GHSA-qjxf-f2mg-c6mc | 6.5.5 | Прямо досяжна | TP (Reachable) | Досяжно на вхідному HTTPServer(WSGIContainer(app)) (app.py:337) |
| `tornado==4.5.1` | `PYSEC-2026-1974` | GHSA-7cx3-6m66-7c5m, CVE-2025-47287 | 6.5 | Прямо досяжна | TP (Reachable) | Досяжно через multipart-парсер Tornado на /yaml_hammer та /xxe_uploader |
| `tornado==4.5.1` | `PYSEC-2026-1975` | GHSA-8w49-h785-mj3c, CVE-2024-52804 | 6.4.2 | Прямо досяжна | TP (Reachable) | Досяжно через парсер HTTP Cookie у кожному запиті до Tornado |
| `tornado==4.5.1` | `PYSEC-2025-266` | GHSA-c98p-7wgm-6p64, CVE-2025-67725 | 6.5.3 | Прямо досяжна | TP (Reachable) | Досяжно через формування HTTP-запитів до Tornado HTTPServer |
| `tornado==4.5.1` | `PYSEC-2025-265` | GHSA-pr2v-jx2c-wg9f, CVE-2025-67724 | 6.5.3 | Прямо досяжна | TP (Reachable) | Досяжно через обробку reason phrase у Tornado HTTPServer |
| `tornado==4.5.1` | `PYSEC-2025-267` | GHSA-jhmp-mqwm-3gq8, CVE-2025-67726 | 6.5.3 | Прямо досяжна | TP (Reachable) | Досяжно через парсинг параметрів HTTP у Tornado |
| `tornado==4.5.1` | `PYSEC-2026-2287` | CVE-2026-35536, GHSA-fqwm-6jpj-5wxc, GHSA-78cv-mqj4-43f7 | 6.5.5 | Умовно-недосяжна | Low / Unreachable path | RequestHandler.set_cookie не викликається |
| `tornado==4.5.1` | `PYSEC-2026-3387` | GHSA-3x9g-8vmp-wqvf, CVE-2026-49853 | 6.5.6 | Умовно-недосяжна | Low / Unreachable path | SimpleAsyncHTTPClient не використовується |
| `tornado==4.5.1` | `PYSEC-2026-3388` | GHSA-cx3h-4qpv-8hc9, CVE-2026-49854 | 6.5.6 | Умовно-недосяжна | Low / Unreachable path | WebSocket-маскування не використовується |
| `tornado==4.5.1` | `PYSEC-2026-3389` | GHSA-mgf9-4vpg-hj56, CVE-2026-49855 | 6.5.6 | Умовно-недосяжна | Low / Unreachable path | Клієнтська gzip-декомпресія Tornado не використовується |
| `tornado==4.5.1` | `PYSEC-2026-3928` | CVE-2026-82397, GHSA-mpf4-983q-p7j4 | 6.5.8 | Прямо досяжна | TP (Reachable) | Досяжно через parse_qs у Tornado для form-urlencoded тіл |
| `tornado==4.5.1` | `GHSA-qppv-j76h-2rpx` | - | 6.3.3 | Прямо досяжна | TP (Reachable) | Досяжно через парсинг chunked/Content-Length у Tornado |
| `tornado==4.5.1` | `GHSA-753j-mpmx-qq6g` | - | 6.4.1 | Прямо досяжна | TP (Reachable) | Досяжно через подвійний заголовок Transfer-Encoding у Tornado |
| `tornado==4.5.1` | `GHSA-w235-7p84-xx57` | - | 6.4.1 | Умовно-недосяжна | Low / Unreachable path | CurlAsyncHTTPClient не використовується |
| `tornado==4.5.1` | `GHSA-pw6j-qg29-8w7f` | - | 6.5.7 | Умовно-недосяжна | Low / Unreachable path | CurlAsyncHTTPClient не використовується |
| `tornado==4.5.1` | `GHSA-chx6-46f5-w4vp` | - | 6.5.9 | Умовно-недосяжна | Low / Unreachable path | CurlAsyncHTTPClient не використовується |
| `tornado==4.5.1` | `GHSA-c2m8-h5v5-343r` | - | 6.5.9 | Умовно-недосяжна | Low / Unreachable path | StaticFileHandler не використовується (статику вимкнено) |
| `tornado==4.5.1` | `GHSA-3hv7-mjh2-fv65` | - | 6.5.9 | Прямо досяжна | TP (Reachable) | Досяжно через парсинг query string у HTTPServerRequest.__init__ |
| `tornado==4.5.1` | `GHSA-8423-8fgw-73vq` | - | 6.5.8 | Прямо досяжна | TP (Reachable) | Досяжно через parse_multipart_form_data до перевірки max_parts |
| `tornado==4.5.1` | `GHSA-pcg2-g6cj-q92c` | CVE-2026-116577 | 6.6 | Прямо досяжна | TP (Reachable) | Досяжно через O(n^2) парсер HTTP-заголовків Tornado |
| `tornado==4.5.1` | `GHSA-r4j5-9xpp-3985` | CVE-2026-115927 | 6.6 | Прямо досяжна | TP (Reachable) | Досяжно через обробку chunked transfer encoding у Tornado |
| `tornado==4.5.1` | `GHSA-pw9p-v7r6-gx4p` | CVE-2026-116578 | 6.6 | Умовно-недосяжна | Low / Unreachable path | tornado.web.RedirectHandler не використовується |
| `tornado==4.5.1` | `GHSA-5cjw-f85j-cv6r` | CVE-2026-126347 | 6.6.1 | Умовно-недосяжна | Low / Unreachable path | tornado.web.RedirectHandler не використовується |
| `urllib3==1.21.1` | `PYSEC-2018-32` | CVE-2018-20060, GHSA-www2-v7xj-xrc6 | 1.23 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2019-133` | CVE-2019-11324, GHSA-mh33-7rrq-662w | 1.24.2 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2019-132` | CVE-2019-11236, GHSA-r64q-w8jr-g9qp | 1.24.3 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2020-148` | GHSA-wqvq-5m8c-6g24, CVE-2020-26137 | 1.25.9 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2023-192` | CVE-2023-43804, GHSA-v845-jxx5-vc9f | 1.26.17, 2.0.6 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2023-207` | GHSA-gwvm-45gx-3cf8, CVE-2018-25091 | 1.24.2 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2023-212` | CVE-2023-45803, GHSA-g4mx-q9vg-27p4 | 1.26.18, 2.0.7 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2026-1999` | GHSA-pq67-6m6q-mj2v, CVE-2025-50181 | 2.5.0 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2026-1995` | GHSA-34jh-p97f-mpxf, CVE-2024-37891 | 1.26.19, 2.2.2 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2026-1994` | GHSA-2xpw-w6gg-jr37, CVE-2025-66471 | 2.6.0 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `urllib3==1.21.1` | `PYSEC-2026-4177` | GHSA-vxq7-64xx-v4gw, CVE-2026-97689 | 2.8.0 | Недосяжна (мертва залежність) | FP-context / Unreachable | Пакет urllib3 не імпортується у vulnerable_flask_app_before/app/ |
| `werkzeug==0.14.1` | `PYSEC-2019-140` | CVE-2019-14806, GHSA-gq9m-qvpx-68hc | 0.15.3 | Умовно-недосяжна | Low / Unreachable path | Інтерактивний debugger Werkzeug вимкнено (запуск через Tornado) |
| `werkzeug==0.14.1` | `PYSEC-2022-203` | CVE-2022-29361 | 2.1.1 | Умовно-недосяжна | Low / Unreachable path | Оспорюваний HTTP smuggling у dev-сервері Werkzeug (використовується Tornado) |
| `werkzeug==0.14.1` | `PYSEC-2023-58` | GHSA-xg9f-g7g7-2323, CVE-2023-25577 | 2.2.3 | Прямо досяжна | TP (Reachable) | Досяжно через multipart-парсер request.files['file'] (/yaml_hammer, /xxe_uploader) |
| `werkzeug==0.14.1` | `PYSEC-2023-57` | GHSA-px8h-6qxv-m22q, CVE-2023-23934 | 2.2.3 | Умовно-недосяжна | Low / Unreachable path | Застосунок не читає браузерні cookie (передає JWT у заголовку Authorization) |
| `werkzeug==0.14.1` | `PYSEC-2023-221` | GHSA-hrfv-mqp8-q5rw, CVE-2023-46136 | 2.3.8, 3.0.1 | Прямо досяжна | TP (Reachable) | Досяжно через завантаження великих файлів у /yaml_hammer та /xxe_uploader |
| `werkzeug==0.14.1` | `PYSEC-2026-1065` | GHSA-j544-7q9p-6xp8, CVE-2019-14322 | 0.15.5 | Умовно-недосяжна | Low / Unreachable path | SharedDataMiddleware та Windows-шляхи не використовуються (Linux) |
| `werkzeug==0.14.1` | `PYSEC-2026-2045` | GHSA-f9vj-2wh5-fj8j, CVE-2024-49766 | 3.0.6 | Умовно-недосяжна | Low / Unreachable path | Windows UNC-шляхи у safe_join не актуальні (Linux) |
| `werkzeug==0.14.1` | `PYSEC-2026-2043` | GHSA-2g68-c3qc-8985, CVE-2024-34069 | 3.0.3 | Умовно-недосяжна | Low / Unreachable path | Інтерактивний debugger Werkzeug вимкнено |
| `werkzeug==0.14.1` | `PYSEC-2026-2046` | CVE-2025-66221, GHSA-hgf8-39gv-g3f2 | 3.1.4 | Умовно-недосяжна | Low / Unreachable path | Windows device names у safe_join не актуальні (Linux) |
| `werkzeug==0.14.1` | `PYSEC-2026-2044` | GHSA-87hc-h4r5-73f7, CVE-2026-21860 | 3.1.5 | Умовно-недосяжна | Low / Unreachable path | Windows device names у safe_join не актуальні (Linux) |
| `werkzeug==0.14.1` | `PYSEC-2026-2320` | CVE-2026-27199, GHSA-29vq-49wr-vm6x | 3.1.6 | Умовно-недосяжна | Low / Unreachable path | Windows device names у safe_join не актуальні (Linux) |
| `werkzeug==0.14.1` | `PYSEC-2026-4312` | GHSA-g6x2-hccm-hh4m, CVE-2026-102598 | 3.1.9 | Умовно-недосяжна | Low / Unreachable path | Windows ADS у safe_join не актуальні (Linux) |

### 5.3. Результат `pip-audit` після виправлення (`after`)

Після видалення невикористовуваних пакетів та оновлення робочих залежностей (`Flask==3.1.3`, `Werkzeug==3.1.9`, `Jinja2==3.1.6`, `Flask-SQLAlchemy==3.1.1`, `SQLAlchemy==2.0.38`, `PyJWT==2.15.1`, `PyYAML==6.0.2`, `python-docx==1.1.2`, `lxml==6.1.0`, `defusedxml==0.7.1`, `Faker==36.1.1`, `gunicorn==23.0.0`) сканер `pip-audit` повернув **No known vulnerabilities found (0 CVE у 0 пакетах)**.
