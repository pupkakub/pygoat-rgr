# РГР «Безпека програмного забезпечення»: аудит PyGoat (Django), варіант 14

Профіль аудиту: SSRF та підробка запитів. Виконала: Мазченко В. В., ІП-32, КПІ ім. Ігоря Сікорського, 2026.

Ціль аудиту – навчальний вразливий застосунок [PyGoat](https://github.com/adeyosemanputra/pygoat), коміт `ade9cd1`. Цей репозиторій містить лише артефакти РГР і змінені файли PyGoat.

## Вміст

| Шлях | Призначення |
|---|---|
| `rgr/deploy/` | Ізольоване середовище Docker Compose (мережа `internal: true`, проксі на 127.0.0.1:8000, синтетичний внутрішній сервіс, початкові дані) |
| `rgr/config/` | Конфігурації Bandit і Gitleaks |
| `rgr/scripts/` | Сканування (`scan.sh`), регресійні тести (`run_tests.sh`), порівняння до/після, smoke-обхід, знімки екрана |
| `rgr/reports/before`, `rgr/reports/after` | Сирі звіти Bandit, Semgrep, pip-audit, Gitleaks, результати тестів, smoke, `check --deploy` |
| `rgr/reports/diff_before_after.txt` | Різниця знахідок до/після |
| `rgr/screenshots/` | Знімки екрана стенда до/після виправлень |
| `rgr/docs/dfd.html` | Діаграма потоків даних з межами довіри |
| `rgr/patches/fixes-and-tests.patch` | Усі зміни коду відносно `ade9cd1` |
| `introduction/`, `pygoat/`, `Dockerfile`, `requirements.txt` | Виправлені файли та регресійні тести (`introduction/tests_security.py`) |

## Підтверджені та усунені вразливості

| ID | Вразливість | CWE | CVSS 3.1 |
|---|---|---|---|
| V-01 | SSRF у `/ssrf_lab2` | CWE-918, CWE-79 | 8.5 |
| V-02 | Читання довільних файлів у `/ssrf_lab` | CWE-22, CWE-73 | 6.5 |
| V-03 | CSRF у переказі коштів (GET) | CWE-352, CWE-650, CWE-1275 | 6.5 |
| V-04 | Захардкоджений ключ підпису JWT | CWE-321, CWE-798 | 8.2 |
| V-05 | Довіра до `X-Forwarded-For` | CWE-348, CWE-290 | 5.3 |
| V-06 | `SECRET_KEY` у коді, `DEBUG=True` | CWE-798, CWE-489, CWE-215 | 6.5 |
| SCA | 187 CVE у 15 залежностях | CWE-1395 | до 9.8 |

## Відтворення

```bash
git clone https://github.com/adeyosemanputra/pygoat.git
cd pygoat
git checkout ade9cd1
```

Вразлива версія (до виправлень): скопіювати в робоче дерево каталог `rgr/` з цього репозиторію і зібрати образ:

```bash
cd rgr/deploy && PYGOAT_TAG=before docker compose build pygoat && cd ../..
```

Виправлена версія: застосувати зміни та зібрати образ:

```bash
git apply rgr/patches/fixes-and-tests.patch
rgr/scripts/gen_env.sh
cd rgr/deploy && PYGOAT_TAG=after docker compose up -d --build && cd ../..
```

Застосунок доступний на http://localhost:8000 (обліковий запис і синтетичні дані – `rgr/deploy/seed.py`).

Автоматизований аналіз і регресійні тести:

```bash
rgr/scripts/scan.sh after
rgr/scripts/run_tests.sh after
python3 rgr/scripts/compare.py
```

Результати: регресійні тести на вразливому коді – `FAILED (failures=39)`, на виправленому – `OK` (23 тести); pip-audit 187 → 0; Semgrep і Bandit – усунено знахідки `ssrf-injection-requests`, `jwt-python-hardcoded-secret`, B105 (SECRET_KEY), B104, B113 без появи нових.

Усі дані стенда синтетичні. Перевірки виконувалися лише над власним ізольованим розгортанням.
