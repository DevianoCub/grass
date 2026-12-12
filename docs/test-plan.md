# Test Plan — MVP

## Статус

- **Статус**: draft
- **Дата**: 2026-11-30

## 1. Цель тестирования

Проверить, что платформа корректно обнаруживает модули, выполняет их по контракту, изолирует ошибки, формирует нормализованный отчёт и применима к desktop/server профилям.

## 2. Уровни тестирования

| Уровень | Цель | Инструменты/подход |
|---|---|---|
| Unit | Парсинг manifest/config, schema validation, нормализация findings, merge профилей | `cargo test` |
| Contract | Совместимость ядра с модулем по input/output | golden JSON fixtures, schema tests |
| Integration | Реальный запуск CLI и модулей на тестовой системе | VM/контейнер Ubuntu LTS, subprocess tests |
| Fault injection | Устойчивость к ошибкам модулей | сломанные модули: timeout, bad JSON, non-zero exit, huge output |
| Security tests | Проверка ограничений платформы | path traversal cases, secret leakage checks, no-shell assertions |
| Manual demo | Показ дипломного сценария | desktop/server профиль, отчёт, audit log |

## 3. Тестовые стенды

| Стенд | Назначение |
|---|---|
| Ubuntu LTS desktop VM/container | Профиль `desktop-baseline`, базовые проверки |
| Ubuntu LTS server VM/container | Профиль `server-baseline`, SSH/firewall/service checks |
| Fixture directory | Манifесты, input/output JSON, искусственные конфиги |

Примечание: destructive/remediation тесты в MVP не выполняются на хостовой системе.

## 4. Функциональные тест-кейсы

| ID | Сценарий | Ожидаемый результат |
|---|---|---|
| F-001 | `modules list` на каталоге с 4 валидными модулями | Список из 4 модулей, метаданные корректны |
| F-002 | `scan --profile desktop-baseline` | Запущены применимые модули, сформирован отчёт |
| F-003 | `scan --profile server-baseline` | Запущены server-модули, отличия профиля отражены в report |
| F-004 | Валидный модуль без findings | `status=ok`, findings пустой, scan успешен |
| F-005 | Валидный модуль с findings | Findings нормализованы, severity/ID/recommendation присутствуют |
| F-006 | Отчёт JSON | Машинно-читаемый JSON, schema/структура стабильны |
| F-007 | Отчёт text | Читаемая сводка, список findings, итог по severity |
| F-008 | Audit log | Записаны время, модуль, профиль, статус, длительность |

## 5. Контрактные и негативные тесты

| ID | Сценарий | Ожидаемый результат |
|---|---|---|
| C-001 | Manifest без обязательного поля | Модуль не загружается, понятная ошибка |
| C-002 | `contract_version` несовместим | Модуль отклонён |
| C-003 | stdout не JSON | Execution error `OUTPUT_INVALID_JSON`, scan продолжается |
| C-004 | JSON не соответствует output schema | `OUTPUT_SCHEMA_INVALID` |
| C-005 | Exit code != 0 | Execution error, stderr captured |
| C-006 | Timeout | Процесс убит, `TIMEOUT`, другие модули продолжают |
| C-007 | Слишком большой stdout | `OUTPUT_LIMIT`, защищённый отказ |
| C-008 | Unsupported target | `skipped` или controlled error согласно policy |
| C-009 | Пустой/частичный output | Валидационная ошибка, не crash ядра |

## 6. Security test cases

| ID | Сценарий | Ожидаемый результат |
|---|---|---|
| S-001 | Config содержит path traversal | Отклонено/нормализовано, нет чтения вне разрешённого контекста |
| S-002 | Модуль пытается вывести секрет/хэш | Политика redaction/запрет; тест на fixtures ловит утечку |
| S-003 | Пользовательский ввод в аргументы | Нет shell interpolation, direct exec only |
| S-004 | Вредоносный manifest entrypoint вне каталога модулей | Отклонено политикой загрузки |
| S-005 | Зависший модуль | Таймаут и kill, ядро остаётся живым |
| S-006 | Модуль с повышенными правами | В отчёте/audit log отмечен privilege mode |

## 7. Модульные тесты MVP

### `ssh-audit`
- Обнаруживает небезопасные значения в fixture sshd_config.
- Корректно обрабатывает отсутствующий файл.
- Различает desktop/server policy (`required`).

### `fs-permissions`
- Находит world-writable/SUID/неверные права на fixture.
- Не падает на отсутствующих путях/permission denied.
- Соблюдает exclude_paths и лимиты.

### `user-auth`
- Находит лишний UID 0 / слабую policy в fixture.
- Не включает секреты из `/etc/shadow` в evidence.
- Корректно сообщает о недостаточных правах чтения.

### `firewall-audit`
- Определяет backend/status по fixture command output.
- Находит запрещённые inbound ports по профилю.
- Возвращает warning/error, если backend не обнаружен.

## 8. Метрики

| Метрика | Цель MVP |
|---|---|
| Успешность скана | 100% модулей дают `ok/warning/error/skipped`, без crash ядра |
| Contract compliance | Все валидные модули проходят schema validation |
| Fault isolation | >= 1 сломанный модуль не блокирует остальные |
| Воспроизводимость | Одинаковый fixture/profile даёт одинаковый JSON report (кроме timestamps) |
| Время скана | Фиксировать; для 4 модулей на VM — приемлемо для демо (порог уточнить) |
| Покрытие рисков | Все T1-T12 из threat model имеют mitigation или явный residual risk |

## 9. Артефакты тестирования

- `tests/contracts/` — fixtures manifest/input/output.
- `tests/integration/` — CLI scans, profile runs.
- `tests/fixtures/` — fake configs, passwd/shadow/login.defs, command outputs.
- `docs/test-plan.md` — данный документ.
- Отчёты прогонов: JSON + text + audit log.

## 10. Критерий приёмки MVP

MVP принимается, если:

1. Все F-001..F-008 проходят на целевом стенде.
2. Все C-001..C-009 обрабатываются контролируемо.
3. S-001..S-006 имеют подтверждённые mitigation/ограничения.
4. 4 модуля работают в desktop и server профилях согласно policy.
5. Демо воспроизводимо по инструкции.
