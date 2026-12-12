# MVP Scope — Модульная программная среда для автоматизации задач обеспечения безопасности Linux-систем

## Статус

- **Статус**: draft
- **Дата**: 2026-11-30
- **Связанные документы**: `architecture.md`, `module-contract.md`, `threat-model.md`, `test-plan.md`, `prior-art.md`

## 1. Цель MVP

Создать CLI-платформу, которая по единому контракту запускает независимые модули аудита безопасности Linux, валидирует их ввод/вывод, агрегирует findings и формирует отчёт.

MVP должен доказать три вещи:

1. **Модульность** — новый модуль подключается через manifest/контракт без изменения кода ядра.
2. **Безопасность выполнения** — ядро изолирует запуск, ограничивает время/объём вывода, валидирует данные, разделяет привилегии.
3. **Практическая польза** — платформа выявляет реальные проблемы конфигурации на desktop и server Linux-системах.

## 2. Целевые системы

| Параметр | Значение MVP |
|---|---|
| ОС | Linux |
| Базовый дистрибутив | Ubuntu LTS (основная цель MVP) |
| Типы систем | Desktop + Server |
| Профили | `desktop-baseline`, `server-baseline` |
| Расширение | Другие дистрибутивы через `supported_targets` и адаптеры проверок после MVP |

## 3. Границы MVP

### Входит в MVP

- Rust workspace: `grass-core`, `grass-cli`, `grass-module-api`/типы контракта.
- Реестр модулей: обнаружение manifest-файлов, проверка метаданных.
- Запуск out-of-process модулей: JSON stdin/stdout, stderr для логов, exit code, timeout, лимит вывода.
- Валидация: manifest schema, input schema, output schema.
- Нормализация findings в единый формат.
- Отчёты: human-readable text + JSON.
- Audit log: кто/когда/какой модуль запускал, статус, длительность, ошибки.
- 4 модуля аудита: `ssh-audit`, `fs-permissions`, `user-auth`, `firewall-audit`.
- Профили desktop/server.
- Базовые unit, contract, integration/fault-injection тесты.

### Не входит в MVP

- Автоматическое remediation/apply на живой системе.
- Rollback изменений системы.
- Web UI, REST daemon, удалённое управление флотом.
- Docker/Podman/Nix как обязательные раннеры модулей.
- Полная поддержка всех дистрибутивов.
- Compliance mapping на CIS/ГОСТ/ISO как полноценный продукт.
- Обнаружение/эксплуатация CVE, патч-менеджмент, EDR/SIEM.

## 4. Зафиксированные развилки

| ID | Решение | Выбор MVP | Примечание |
|---|---|---|---|
| D1 | Модель модулей | Out-of-process процессы | In-process trait оставить возможным внутренним оптимизацией, не контрактом MVP |
| D2 | Контракт | JSON stdin/stdout + JSON Schema | JSON-RPC/gRPC — после MVP |
| D3 | Режим | Audit-only | Контракт должен иметь поля для будущего `dry-run/remediation`, но MVP их не исполняет |
| D4 | Целевая ОС | Desktop + Server, Ubuntu LTS baseline | Профили обязательны |
| D5 | Язык ядра | Rust | Модули могут быть на других языках, если соблюдают контракт |
| D6 | Привилегии | Core unprivileged; модули декларируют права | Privileged helper/sudo/capabilities — контролируемо и явно |
| D7 | Отчёты | Text + JSON + audit log file | DB/Web — после MVP |
| D8 | Правила | Код модуля + лёгкий профиль/config | Compliance engine — после MVP |

## 5. Модули MVP

| Модуль | Назначение | Desktop | Server | Привилегии |
|---|---|---|---|---|
| `ssh-audit` | Проверка конфигурации SSH и прав на конфиг | Если SSH установлен/включён | Обязательная проверка | Обычно read-only |
| `fs-permissions` | Права на критичные файлы, SUID/SGID, world-writable | Да | Да, расширенный набор путей | read-only, выборочно повышенные права |
| `user-auth` | UID 0, базовая password policy, sudo/auth гигиена | Да | Да, строже | Возможен доступ к `/etc/shadow` через контролируемый режим |
| `firewall-audit` | Наличие/статус firewall, рискованные inbound правила | Да | Да, allowlist сервисов | read-only, возможен запуск системных команд |

## 6. CLI MVP

Предполагаемые команды:

```bash
grass modules list
grass scan --profile desktop-baseline --format text
grass scan --profile server-baseline --format json --output report.json
grass report --input report.json --format text
```

Коды выхода (черновик):

- `0` — скан завершён, критичных ошибок выполнения нет; findings могут присутствовать.
- `1` — есть findings уровня `high/critical` или policy fail (настраивается).
- `2` — ошибка выполнения ядра/контракта/модуля.

Точное поведение кодов выхода фиксируется в `architecture.md`.

## 7. Критерии готовности MVP

- Новый модуль подключается без изменения кода ядра.
- `grass scan` выполняет все 4 модуля для выбранного профиля.
- Невалидный output, таймаут, crash модуля не ломают весь scan.
- Каждый finding содержит минимум: `id`, `severity`, `title`, `evidence`, `recommendation`.
- Отчёт содержит контекст: target OS, тип системы, профиль, время запуска.
- Audit log фиксирует запуск модулей и ошибки.
- Есть воспроизводимый демо-стенд и тесты по `test-plan.md`.

## 8. Риски MVP

| Риск | Влияние | Митигация |
|---|---|---|
| Различия desktop/server | Ложные срабатывания | Профили и `supported_targets` |
| Различия дистрибутивов | Нестабильные проверки | Ubuntu LTS как baseline, явные ограничения |
| Опасные remediation | Повреждение системы | Audit-only MVP, remediation только в дизайне контракта |
| Привилегированный доступ | Риск эскалации | Core unprivileged, декларация прав, audit log |
| Вредоносный/сломанный модуль | DoS, injection, утечка | Schema validation, timeout, output limit, no shell interpolation |
| Раздувание scope | Незавершённый диплом | Жёсткие границы MVP и список не-целей |

## 9. Следующие документы

- `architecture.md` — компоненты, потоки данных, ADR.
- `module-contract.md` — manifest, input/output schemas, ошибки.
- `threat-model.md` — модель угроз платформы.
- `test-plan.md` — тесты, стенды, метрики.
- `prior-art.md` — аналоги и позиционирование.
