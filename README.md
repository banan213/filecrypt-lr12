# Асиметричне шифрування файлів — CI/CD та розгортання (ЛР №12)

Навчальний вебзастосунок на Go (курсова робота, варіант 2, ВНТУ, гр. АІ-25б, Заїка Артур Олександрович).

Реалізує генерацію пар ключів `RSA-3072`, гібридне шифрування файлів (`AES-256-GCM` + `RSA-OAEP-SHA256`, контейнер `L09F v1`) та перевірку цілісності до видачі відновленого файла.

> **Увага:** навчальний стенд. Сервер обробляє відкриті дані та переданий закритий ключ у межах запиту; використовуйте лише навчальні/синтетичні файли й одноразові ключі.

## Локальний запуск (без Docker)

Потрібен Go `1.26.12`:

```bash
go test -v ./...
go run ./cmd/server -config config.json
```

За замовчуванням сервер слухає лише loopback (`http://127.0.0.1:8080`) і перевіряє `Host`, `Origin` та заголовок `X-Lab-Request: 1`.

Несекретні діагностичні маршрути:
- `GET /healthz` — перевірка готовності процесу та доступності тимчасового каталогу результатів;
- `GET /version` — версія застосунку, commit SHA, час складання та криптосхема.

## Контейнерний запуск (linux/amd64)

```bash
docker build --platform linux/amd64 \
  --build-arg APP_VERSION=1.2.0 \
  --build-arg APP_COMMIT="$(git rev-parse HEAD)" \
  --build-arg APP_BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -t filecrypt:local .

docker run --rm -p 127.0.0.1:8080:8080 \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -e BIND_HOST=0.0.0.0 -e PORT=8080 \
  filecrypt:local
```

Шаблон змінних середовища без секретів наведено у [`.env.example`](.env.example).

## Автоматичні перевірки та CI/CD

- `scripts/test-unit.sh` — `go vet`, модульні тести, покриття та `go test -race`;
- `scripts/test-integration.sh` — інтеграційні HTTP-тести, конфігуровані ліміти (`test-config.cjs`) та тайм-аути/аварійне прибирання (`test-process.cjs`);
- `scripts/test-e2e.sh` — браузерні наскрізні тести (Playwright + Chromium);
- `scripts/scan-sast.sh` — SAST (Semgrep CE `1.188.0`, профіль `security/security-audit.yaml` та `security/check_sast.py` з ЛР №11);
- `scripts/scan-sca.sh` — SCA (`govulncheck` + `npm audit`);
- `scripts/scan-secrets.sh` — пошук секретів (`gitleaks`);
- `scripts/smoke-container.sh` — smoke-перевірка зібраного/опублікованого образу;
- `scripts/smoke-deploy.sh` — post-deploy smoke з очікуванням нового `commit SHA` та синтетичним roundtrip.

Workflow-файли в `.github/workflows/`:
- `ci.yml` — перевірки (`push`/`pull_request`/`workflow_dispatch`), однократна збірка й smoke образу, публікація в GHCR (тільки `main`), розгортання за незмінним `digest` на Render та post-deploy smoke;
- `rollback.yml` — ручне повернення на попередній перевірений `digest`;
- `load-test.yml` — окремий ручний навантажувальний тест на ізольованому runner;
- `dast-ci.yml` — окремий ручний пасивний DAST (OWASP ZAP Baseline) в ізольованій Docker-мережі runner.
