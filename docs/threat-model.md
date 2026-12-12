# Threat Model — Платформа и модули

## Статус

- **Статус**: draft
- **Дата**: 2026-11-30
- **Метод**: упрощённый STRIDE/attack-surface подход для MVP

## 1. Объект моделирования

Моделируем не только Linux-хост, но и саму платформу `grass`: CLI, core, registry, runner, контракты, модули, профили, отчёты, audit log.

## 2. Активы

| Актив | Почему важен |
|---|---|
| Целостность хоста | Платформа не должна ухудшать безопасность системы |
| Конфиденциальность данных | `/etc/shadow`, ключи, токены, приватные сведения не должны утекать |
| Целостность отчёта | Findings должны отражать реальное состояние |
| Целостность ядра/модулей | Подмена модуля/manifest даёт выполнение недоверенного кода |
| Доступность скана | Один модуль не должен ломать весь прогон |
| Audit trail | Действия должны быть трассируемы |

## 3. Границы доверия

```text
[User/Operator]
      |
      v
[grass-cli] --trusted config?--> [profiles/manifests on disk]
      |
      v
[grass-core/runner] ===== trust boundary ===== [module process]
      |                                           |
      +--> [filesystem / system commands / OS state]
      |
      +--> [reports / audit log]
```

- Пользовательский ввод, config, manifests, module output — **недоверенные до валидации**.
- Модуль — **полу-доверенный/недоверенный** процесс, даже если локальный.
- Файловая система и вывод системных команд — источник наблюдений, но не источник доверия.

## 4. Основные угрозы

| ID | Угроза | Поверхность | STRIDE | Влияние | Митигация MVP | После MVP |
|---|---|---|---|---|---|---|
| T1 | Вредоносный модуль выполняет произвольные действия | manifest/entrypoint | E/T | Компрометация хоста | Allowlist модулей, явный путь, декларация прав, review manifests | Подпись модулей, sandbox, capabilities |
| T2 | Command injection через config/input | runner, module args | T/E | Выполнение чужих команд | Direct exec, no shell, schema validation, typed args | seccomp/AppArmor |
| T3 | Path traversal / чтение неразрешённых файлов | config paths, module file access | I/E | Утечка данных | Нормализация путей, allowlist базовых путей, запрет `..` в опасных контекстах | Mandatory access control |
| T4 | Утечка секретов в findings/logs | module output, stderr, report | I | Компрометация учётных данных | Redaction policy, запрет raw shadow/hash/key dumps, review output | DLP-like фильтры, secret scanners |
| T5 | DoS зависшим/шумным модулем | runner | D | Скан недоступен | Timeout, stdout/stderr size limit, kill process, fail isolated | cgroups, CPU/memory limits |
| T6 | Подмена manifest/модуля на диске | filesystem | T/E | Запуск вредоносного кода | Права на директорию модулей, предупреждения, контроль источника | Hash/signature verification |
| T7 | Некорректный output ломает ядро | stdout parsing | D/T | Падение/неверный отчёт | Strict JSON parse, schema validation, size limit | Fuzzing контрактов |
| T8 | Ложные findings / ложное чувство безопасности | module logic, profile | T/I | Неверные решения оператора | Чёткие evidence/expected/actual, тесты на fixtures, профильные ожидания | Baseline comparison, compliance tests |
| T9 | Опасное remediation | future apply mode | T/E/D | Повреждение системы | В MVP remediation отключён | Dry-run, backup, rollback, explicit approval |
| T10 | TOCTOU при проверке и будущих изменениях | filesystem/config checks | T | Неверное применение мер | MVP audit-only; фиксировать observed evidence | Atomic checks/apply, re-verify before apply |
| T11 | Privilege escalation через ядро | runner, privileged helper | E | Полный root compromise | Core unprivileged, минимальные права, отсутствие setuid на ядре | Узкий privileged helper API, audit |
| T12 | Audit log tampering | log file | T/R | Потеря трассируемости | Отдельный файл, права доступа, append-only подход по возможности | Централизованный лог/подпись |

## 5. Недоверенные входы

- CLI аргументы.
- Профили/config файлы.
- Manifest модуля.
- Output/stdout/stderr модуля.
- Содержимое системных файлов, читаемых модулями.
- Имя/путь модуля и внешние пути в config.

Все перечисленные входы должны валидироваться до использования в критичных операциях.

## 6. Политика привилегий MVP

- Core не требует root.
- Модуль `unprivileged` по умолчанию.
- Модуль с повышенными правами должен иметь `privileges.required=true` и явное описание зачем.
- В отчёте и audit log фиксируется, запускался ли модуль с повышенными правами.
- Любой будущий `apply` режим — только отдельный явный флаг и подтверждённый профиль.

## 7. Security requirements для реализации

- [ ] Direct process spawn, без `sh -c`.
- [ ] JSON Schema validation для manifest/input/output.
- [ ] Таймаут на каждый модуль.
- [ ] Лимит stdout/stderr.
- [ ] Нормализация и проверка путей.
- [ ] Запрет секретов в findings.
- [ ] Audit log для каждого запуска.
- [ ] Ошибка модуля не прерывает весь scan.
- [ ] Профили desktop/server ограничивают применимость правил.
- [ ] Тесты на malicious/invalid module output.

## 8. Остаточные риски MVP

- Локальный пользователь с правом менять каталог модулей может подменить модуль.
- Без подписи модулей доверие к источнику ограничено организационными мерами.
- Audit-only не устраняет найденные уязвимости — только сообщает о них.
- Проверки могут отличаться по дистрибутивам; вне Ubuntu LTS результат считается best-effort.
