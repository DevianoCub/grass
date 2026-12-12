# Module Contract — MVP

## Статус

- **Статус**: draft
- **Дата**: 2026-11-30
- **Область**: контракт out-of-process модулей для `grass`

## 1. Цель контракта

Контракт определяет, как ядро обнаруживает, запускает, валидирует и интерпретирует модуль безопасности. Модуль считается совместимым, только если он соблюдает manifest, input/output schema и правила выполнения.

## 2. Модель выполнения

- Модуль — отдельный исполняемый процесс.
- Ядро передаёт входной JSON через `stdin`.
- Модуль возвращает **ровно один** JSON-объект через `stdout`.
- `stderr` используется для диагностических логов, не для результата.
- Ненулевой exit code означает ошибку выполнения модуля.
- Ядро применяет timeout, лимит размера stdout/stderr, валидацию schema.

## 3. Структура модуля

```text
modules/<module-id>/
  manifest.json
  schemas/
    input.schema.json      # опционально, можно встроить/ссылаться
    output.schema.json     # опционально
  bin/<executable>         # или другой entrypoint
  README.md                # опционально для человека, не источник истины
```

Для MVP допустим упрощённый вариант: `manifest.json` + исполняемый файл.

## 4. Manifest

`manifest.json` — машинно-читаемый источник истины.

```json
{
  "contract_version": "1.0",
  "id": "ssh-audit",
  "version": "0.1.0",
  "name": "SSH Audit",
  "description": "Checks SSH daemon configuration for insecure settings",
  "type": "audit",
  "entrypoint": "./bin/ssh-audit",
  "supported_targets": [
    { "os": "linux", "distro": "ubuntu", "versions": ["24.04"], "roles": ["desktop", "server"] }
  ],
  "privileges": {
    "required": false,
    "mode": "unprivileged",
    "capabilities": [],
    "paths_read": ["/etc/ssh/sshd_config"],
    "paths_write": [],
    "commands": []
  },
  "timeout_ms": 30000,
  "input_schema": "schemas/input.schema.json",
  "output_schema": "schemas/output.schema.json",
  "tags": ["ssh", "hardening", "audit"]
}
```

### Обязательные поля manifest

| Поле | Тип | Описание |
|---|---|---|
| `contract_version` | string | Версия контракта, MVP: `1.0` |
| `id` | string | Уникальный стабильный ID, `[a-z0-9-]+` |
| `version` | string | SemVer модуля |
| `name` | string | Человекочитаемое имя |
| `description` | string | Краткое описание |
| `type` | string | MVP: `audit` |
| `entrypoint` | string | Относительный путь к исполняемому файлу |
| `supported_targets` | array | Где модуль поддерживается |
| `privileges` | object | Декларация требуемых прав |
| `timeout_ms` | integer | Таймаут по умолчанию |

## 5. Input

Ядро формирует input. Модуль не доверяет input без валидации.

```json
{
  "contract_version": "1.0",
  "module_id": "ssh-audit",
  "mode": "check",
  "target": {
    "os": "linux",
    "distro": "ubuntu",
    "version": "24.04",
    "role": "server",
    "profile": "server-baseline"
  },
  "config": {
    "sshd_config_path": "/etc/ssh/sshd_config",
    "rules": {
      "permit_root_login": "no",
      "password_authentication": "no"
    }
  },
  "limits": {
    "timeout_ms": 30000,
    "max_output_bytes": 1048576
  }
}
```

### Правила input

- `mode` в MVP: только `check`.
- Будущие значения: `dry-run`, `apply` — зарезервированы, но не реализованы.
- `config` валидируется ядром до передачи, если задана schema.
- Ядро не передаёт секреты в `config`, если модуль их не запросил явно в manifest (после MVP).

## 6. Output

```json
{
  "contract_version": "1.0",
  "module_id": "ssh-audit",
  "module_version": "0.1.0",
  "status": "ok",
  "started_at": "2026-11-30T12:00:00Z",
  "finished_at": "2026-11-30T12:00:01Z",
  "findings": [
    {
      "id": "SSH-001",
      "severity": "high",
      "title": "Password authentication is enabled",
      "description": "SSHD allows password authentication, increasing brute-force risk.",
      "evidence": {
        "path": "/etc/ssh/sshd_config",
        "observed": "PasswordAuthentication yes"
      },
      "expected": "PasswordAuthentication no",
      "actual": "PasswordAuthentication yes",
      "recommendation": "Disable password authentication when key-based auth is configured.",
      "remediation": {
        "supported": false,
        "kind": "none"
      },
      "references": ["CIS-like SSH hardening baseline"],
      "tags": ["ssh", "authentication"]
    }
  ],
  "errors": []
}
```

### Статусы модуля

| Status | Значение |
|---|---|
| `ok` | Модуль выполнился, findings могут быть или отсутствовать |
| `warning` | Выполнился, но есть нефатальные проблемы сбора данных |
| `error` | Не смог выполнить проверку корректно |
| `skipped` | Не применим к target/profile |

### Severity

`info`, `low`, `medium`, `high`, `critical`.

## 7. Finding schema (минимум)

| Поле | Обязательное | Описание |
|---|---|---|
| `id` | да | Стабильный ID правила в рамках модуля |
| `severity` | да | Уровень серьёзности |
| `title` | да | Короткое название |
| `description` | нет | Подробности |
| `evidence` | да | Наблюдаемые данные; без секретов |
| `expected` | нет | Ожидаемое состояние |
| `actual` | нет | Фактическое состояние |
| `recommendation` | да | Что делать |
| `remediation.supported` | да | В MVP обычно `false` |
| `references` | нет | Внешние/внутренние ссылки |
| `tags` | нет | Метки |

## 8. Ошибки выполнения

Ошибки модуля возвращаются в `errors[]` при `status=error|warning`, либо ядро фиксирует execution error при crash/timeout/invalid output.

```json
{
  "code": "CONFIG_NOT_FOUND",
  "message": "sshd_config was not found",
  "path": "/etc/ssh/sshd_config",
  "recoverable": true
}
```

Коды ошибок ядра (черновик): `MANIFEST_INVALID`, `UNSUPPORTED_TARGET`, `INPUT_INVALID`, `SPAWN_FAILED`, `TIMEOUT`, `OUTPUT_LIMIT`, `OUTPUT_INVALID_JSON`, `OUTPUT_SCHEMA_INVALID`, `EXIT_NONZERO`, `PERMISSION_DENIED`.

## 9. Правила безопасности контракта

- Модуль не получает shell-команду от пользователя; ядро запускает entrypoint напрямую.
- Пути и аргументы валидируются; запрет path traversal вне разрешённого контекста.
- Модуль не пишет секреты в stdout/stderr/report.
- Ядро ограничивает stdout/stderr по размеру.
- Ядро завершает процесс по timeout (`SIGTERM`, затем `SIGKILL` после grace period — деталь реализации).
- Модуль должен быть идемпотентным в режиме `check`.
- Manifest — единственный источник истины о правах; README не используется для доверия.

## 10. Совместимость версий

- `contract_version` в manifest/input/output обязателен.
- Ядро MVP поддерживает только `1.0`.
- Несовместимая версия = отказ загрузки/запуска с понятной ошибкой.
- Изменения схемы: additive-поля допустимы в minor; breaking — новая major версия контракта.
