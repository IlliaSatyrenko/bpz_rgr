# Аудит захищеності "Документообіг" (`lab05_vulnapp`, РГР Варіант 17)

**Профіль аудиту:** `Vulnerable Flask App` (Python) - контроль доступу та IDOR.
Дві версії застосунку навмисно рознесено у **дві окремі папки** для зручної навігації:
- `lab05_vulnapp_before/` - початкова вразлива версія (`ВРАЗЛИВІСТЬ 1`-`13` + `CWE-384`, `Flask 2.2.4`, `Werkzeug 2.2.3`, `Jinja2 3.1.2`, `requests 2.31.0`)
- `lab05_vulnapp_after/` - виправлена версія (Reference Monitor, CSRF, нормалізація шляхів, `scrypt`, `USER appuser`, `gunicorn --preload`, `Flask 3.1.3`, `Werkzeug 3.1.9`, `Jinja2 3.1.6`, `requests 2.33.1`)

## Інші каталоги
- `security/` - `Dockerfile.scanner`, власні shift-left правила Semgrep (`rules/vulnapp_ac_rules.yml`), `gitleaks_strict.toml`, `gate.py`
- `tools/` - калькулятор CVSS v3.1 (`cvss.py`), пакетний розрахунок (`scoring.py`), генератор PNG-діаграм (`render_diagrams.py`)
- `tests/test_regression.py` - 4 функціональні + 10 регресійних тестів безпеки (`pytest`, разом 14 тестів)
- `evidence/` - докази експлуатації `before/` та перевірки `after/` (`poc_output.json`, `curl_proofs.txt`, `pytest_*.txt`, `docker_ps.txt`, `screenshots/*.png`)
- `reports/` - звіти `Bandit`, `Semgrep` (`default` і `with_custom`), `pip-audit`, CycloneDX `sbom.json`, `Gitleaks`, `gate.txt` (`before/` і `after/`)
- `docs/` - модель загроз (`threat_model.md`), DFD (`dfd.mmd`), тріаж (`triage.md`), оцінки CVSS (`cvss_scores.json`), діаграми (`diagrams/*.png`), фінальний звіт (`RGR_Variant17_BPZ_2026.docx`, `RGR_Variant17_BPZ_2026.pdf`)

## Локальний запуск (обов'язково зупиняти через `down -v`)

Вразлива версія (`before`):
```powershell
docker compose -f lab05_vulnapp_before/docker-compose.yml up -d --build --wait
.\.venv\Scripts\pytest.exe -v tests/test_regression.py
docker compose -f lab05_vulnapp_before/docker-compose.yml down -v
```

Виправлена версія (`after`):
```powershell
docker compose --env-file .env -f lab05_vulnapp_after/docker-compose.yml up -d --build --wait
.\.venv\Scripts\pytest.exe -v tests/test_regression.py
docker compose -f lab05_vulnapp_after/docker-compose.yml down -v
```
