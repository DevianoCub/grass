# Architecture — MVP

## Статус

- **Статус**: draft
- **Дата**: 2026-11-30

## 1. Архитектурная цель

Построить модульное ядро, которое запускает независимые security-модули по стабильному контракту, не привязываясь к их языку и внутренней реализации.

## 2. Принципы

- **Core зависит от контракта, не от реализации модуля**.
- **Out-of-process first**: модуль — отдельный процесс.
- **Audit-only MVP**: никаких автоизменений системы.
- **Least privilege**: ядро без root по умолчанию; права модуля декларируются.
- **Fail isolated**: ошибка одного модуля не валит весь scan.
- **Machine-checkable**: manifest/input/output валидируются схемами.
- **Reproducible**: одинаковый профиль и target дают воспроизводимый отчёт.

## 3. Компоненты

```text
+------------------------------- grass-cli ----------------------------------+
| commands: modules list | scan | report                                    |
+------------------------------------+--------------------------------------+
                                     |
+------------------------------------v--------------------------------------+
|                                grass-core                                  |
| Registry | Config/Profiles | Validator | Runner | Normalizer | Report/Audit|
+-------------------+----------------+-------------------+-------------------+
                    |                |                   |
            manifests/schemas   process spawn        text/json/audit log
                    |                |
                    +--------+-------+
                             |
                    +--------v--------+
                    | security module |
                    | stdin JSON      |
                    | stdout JSON     |
                    | stderr logs     |
                    +-----------------+
```

### Ответственность компонентов

| Компонент | Ответственность | Не делает |
|---|---|---|
| `grass-cli` | Парсинг аргументов, выбор профиля, вывод | Не содержит логику проверок |
| `Registry` | Поиск модулей, чтение manifest, индекс | Не запускает модули |
| `Validator` | JSON Schema/serde валидация manifest/input/output | Не интерпретирует предметную логику |
| `Config/Profiles` | Загрузка desktop/server профилей, merge config | Не хранит секреты в открытом виде |
| `Runner` | Spawn процесса, timeout, capture stdout/stderr, exit code | Не парсит доменные findings |
| `Normalizer` | Приведение output к единой модели Finding/Report | Не меняет смысл findings |
| `Reporter` | Text/JSON отчёт, коды выхода | Не выполняет проверки |
| `Audit log` | Журнал запусков и ошибок | Не является SIEM |

## 4. Поток выполнения `scan`

1. CLI читает аргументы: профиль, target, формат, output.
2. Core загружает профиль (`desktop-baseline`/`server-baseline`).
3. Registry находит модули и читает `manifest.json`.
4. Validator проверяет manifest и совместимость `supported_targets`.
5. Для каждого выбранного модуля Core формирует input JSON.
6. Runner запускает entrypoint процесса, пишет input в stdin.
7. Runner ждёт завершения с timeout, собирает stdout/stderr, контролирует лимиты.
8. Validator проверяет stdout как JSON и по schema.
9. Normalizer преобразует output в внутреннюю модель.
10. Reporter агрегирует findings, формирует text/json отчёт.
11. Audit log записывает событие выполнения.
12. CLI возвращает код выхода.

## 5. Модель данных (внутренняя)

```text
ScanRequest
  profile
  target
  modules[]
  output_format

ModuleManifest
  id, version, type, entrypoint, supported_targets, privileges, timeout

ModuleExecutionResult
  module_id
  status: ok|warning|error|skipped
  findings[]
  errors[]
  timing
  raw_stderr_ref?

Finding
  id, severity, title, description?
  evidence, expected?, actual?
  recommendation
  remediation.supported
  references[], tags[]

ScanReport
  scan_id, started_at, finished_at
  target, profile
  summary{total, by_severity, by_status}
  results[]
```

## 6. Профили desktop/server

Профили — data-driven overlay поверх дефолтов модуля.

```toml
# примерная идея, формат можно уточнить
profile = "server-baseline"
target_role = "server"

[modules.ssh-audit]
enabled = true
required = true

[modules.ssh-audit.config]
permit_root_login = "no"
password_authentication = "no"

[modules.firewall-audit.config]
required = true
allowed_inbound_ports = [22, 80, 443]
```

Для desktop профиль может ставить `ssh-audit.required=false` и другой allowlist портов.

## 7. Привилегии и изоляция

### MVP

- Core запускается обычным пользователем.
- Модули декларируют права в manifest.
- Если модулю нужен привилегированный доступ, запуск помечается как privileged и требует явного пользовательского выбора/настройки.
- Runner не использует shell interpolation; только direct exec argv.

### После MVP

- Отдельный privileged helper с узким API.
- Linux capabilities вместо полного root.
- Опциональный sandbox: namespaces/seccomp/AppArmor/SELinux profiles.
- Контейнерный/Nix runner как адаптер.

## 8. Обработка ошибок

| Ситуация | Поведение |
|---|---|
| Manifest невалиден | Модуль не загружается, ошибка в отчёте/registry |
| Target не поддерживается | `skipped` или controlled error по policy |
| Модуль не стартует | execution error, остальные модули продолжают |
| Timeout | процесс завершается, execution error |
| Stdout не JSON | execution error, stderr сохраняется в audit/debug |
| Output не проходит schema | execution error |
| Exit code != 0 | execution error, stderr включается в диагностику |
| Частичный сбор данных | `warning` + errors[] |

## 9. Структура репозитория (целевой ориентир)

```text
grass/
  Cargo.toml
  crates/
    grass-cli/
    grass-core/
    grass-module-api/        # типы/serde/schema helpers
  modules/
    ssh-audit/
    fs-permissions/
    user-auth/
    firewall-audit/
  profiles/
    desktop-baseline.toml
    server-baseline.toml
  docs/                      # или ссылка на внешние diploma docs
  tests/
    contracts/
    integration/
    fixtures/
```

## 10. Ключевые ADR для принятия

| ADR | Вопрос | Рекомендация |
|---|---|---|
| ADR-001 | Модель модулей | Out-of-process process contract |
| ADR-002 | Формат контракта | JSON stdin/stdout + schema version |
| ADR-003 | Язык ядра | Rust workspace |
| ADR-004 | Режим MVP | Audit-only, remediation-ready contract |
| ADR-005 | Целевые профили | Ubuntu LTS desktop+server |
| ADR-006 | Privilege model | Unprivileged core, explicit module privileges |
| ADR-007 | Отчётность | Text + JSON + audit log |
| ADR-008 | Runner strategy | Native direct-exec first, adapters later |
