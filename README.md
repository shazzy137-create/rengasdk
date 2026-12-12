# Renga SDK: Security Quest — Аудит ИБ и безопасное устранение уязвимостей BIM-модели

Комплексное решение для аудита информационной безопасности объектов критической информационной инфраструктуры (КИИ) в BIM-модели **Renga**, криптографического контроля целостности отчётов (канонический **SHA-256**) и транзакционного устранения выявленных уязвимостей в соответствии с требованиями безопасной разработки **ГОСТ Р 56939-2024**.

---

## 1. Архитектура решения и соблюдение правил Renga API

> **Соблюдение терминологического правила Renga SDK:** для чтения и записи пользовательских атрибутов (`Security_Level`, `Encryption_Status`) используются **исключительно** интерфейсы свойств (`IPropertyManager` на уровне `IProject`, `IPropertyContainer` и `IProperty` на уровне `IModelObject`). Интерфейс размерных параметров `IParameterContainer` не используется.

### Структура проекта

| Файл / Модуль | Назначение |
|---|---|
| `renga_security.py` | Единая CLI-точка входа (`audit`, `hash`, `verify`, `remediate`, `validate`, `backup`, `rollback`, `demo`) |
| `renga_security/renga_client.py` | Безопасная COM-обёртка над `Renga.Application.1` (`IApplication`, `IProject`, `IModel`, `IModelObject`, `IPropertyManager`, `IPropertyContainer`, `IProperty`, `IOperation`) |
| `renga_security/auditor.py` | **Этапы 1–2:** инвентаризация активов `Security_Level = Top_Secret`, выявление уязвимостей `Encryption_Status`, fallback имени `Object_<id>`, генерация `report.json` |
| `renga_security/integrity.py` | **Этап 3:** канонизация JSON (`sort_keys=True`, `separators=(",", ":")`, `UTF-8` без BOM), защита от дублирования ключей, расчёт/сверка `report.sha256` (`hmac.compare_digest`), схема `Report_Contract.md` |
| `renga_security/remediator.py` | **Этап 4:** многоуровневая валидация перед изменением, атомарная транзакция `IOperation` (`Start()` / `Apply()` / `Rollback()`), идемпотентность, аудит-лог `было -> стало` |
| `renga_security/backup.py` | **Бонус:** версионированное резервное копирование `.rnp` в `backups/manifest.json` с контролем SHA-256 бинарника и автоматическим освобождением файловой блокировки Renga при откате |
| `renga_security/validator.py` | **Бонус:** кросс-валидатор `report.json` + `report.sha256` + живой модели `.rnp` (детекция добавленных/удалённых объектов и ручного изменения свойств в Renga) |
| `renga_security/logger.py` | Структурированное логирование событий ИБ и аудита (`security_audit.log` в `UTF-8` с метками ISO-8601 + консоль) |
| `tests/test_security_quest.py` | Автоматические модульные (mock COM) и сквозные интеграционные тесты на живой Renga |

### Ключевая особенность модели `security_audit_model.rnp`, выявленная при аудите

В `IPropertyManager` модели `security_audit_model.rnp` зарегистрированы **дублирующиеся по имени** определения свойств с разными GUID:
- `Security_Level`: пустой дубликат `{A288D248-C715-4796-A911-83B2DCD4BDD9}` и активное свойство `{6F1D2C3A-8B4E-4A57-9C21-3E5D7A90B1F4}`;
- `Encryption_Status`: активное свойство `{B7A94E52-0D3C-4F68-A1E9-52C8D4F6730B}` и пустой дубликат `{B399E359-D826-5807-BA22-94C3EDE5CEEA}`.

Модуль `RengaClient` анализирует **все** зарегистрированные GUID с целевым именем в `IPropertyManager`, корректно определяя активное свойство и фактическую защищённость объекта.

---

## 2. Требования к стенду (Tech Check)

- **ОС:** Windows 10/11 (x64)
- **САПР:** Renga Standard / Professional версии **9.1+** (проверено на `9.4.0.34553`)
- **Python:** 3.10+ (x64) с пакетом `pywin32` (внешние зависимости сверх `pywin32` не требуются)

Проверка окружения:
```powershell
pip list | findstr pywin32
```

---

## 3. Инструкция запуска

Все команды выполняются из рабочей директории `e:\modelrenga`.

### 3.1. Этапы 1–3: Аудит модели, генерация `report.json` и `report.sha256`
```powershell
# Работа с уже открытым в окне Renga проектом (не падает, если проект закрыт или свойства нет):
python renga_security.py audit

# Или с автоматическим открытием указанного файла модели .rnp:
python renga_security.py audit --model security_audit_model.rnp
```

### 3.2. Этап 3: Пересчёт и проверка целостности `report.json`
```powershell
# Вычислить канонический SHA-256 для существующего report.json:
python renga_security.py hash --report report.json --sha256 report.sha256

# Проверить целостность отчёта (при любой подмене выводит [SECURITY ALERT] Отчет был скомпрометирован!):
python renga_security.py verify --report report.json --sha256 report.sha256
```

### 3.3. Этап 4: Безопасное устранение уязвимостей (`Encryption_Status = AES-256`)
```powershell
# Проверить report.sha256, схему JSON, модель Renga, создать бэкап .rnp и применить транзакцию IOperation:
python renga_security.py remediate --save
```

### 3.4. Бонусный этап: Резервное копирование, откат, кросс-валидация и автотесты
```powershell
# Список версий резервных копий и ручное создание точки сохранения:
python renga_security.py backup list
python renga_security.py backup create --label before-manual-edit

# Откат модели .rnp к исходной версии v001 с автоматическим переоткрытием в Renga:
python renga_security.py rollback --version v001

# Кросс-валидация отчёта с живой моделью Renga (ДО исправления + сверка с answer_key.json):
python renga_security.py validate --reference answer_key.json

# Кросс-валидация модели ПОСЛЕ исправления (ожидается 0 уязвимых объектов Top_Secret):
python renga_security.py validate --expect-remediated

# Запуск всех модульных и живых COM-интеграционных автотестов:
python -m unittest discover -s tests -v
```

### 3.5. Полная демонстрация «ДО / ПОСЛЕ» для защиты (все 5 пунктов регламента)
```powershell
python renga_security.py demo --save
```
*(Флаг `--restore-original` при необходимости автоматически откатывает модель к исходному состоянию в конце демонстрации).*

---

## 4. Примеры логов и работы механизмов защиты (`security_audit.log`)

### 4.1. Инвентаризация активов (Этап 1), поиск уязвимостей (Этап 2) и хеширование (Этап 3)
```text
2026-12-12T17:39:08+0300 | INFO     | Подключено к Renga COM API (версия 9.4.0.34553)
2026-12-12T17:39:08+0300 | INFO     | Аудит открытого проекта: E:\modelrenga\security_audit_model.rnp
2026-12-12T17:39:08+0300 | INFO     | Найдено определений свойства 'Security_Level' в IPropertyManager: 2 ({A288D248-C715-4796-A911-83B2DCD4BDD9}, {6F1D2C3A-8B4E-4A57-9C21-3E5D7A90B1F4})
2026-12-12T17:39:08+0300 | INFO     | Найдено определений свойства 'Encryption_Status' в IPropertyManager: 2 ({B7A94E52-0D3C-4F68-A1E9-52C8D4F6730B}, {B399E359-D826-5807-BA22-94C3EDE5CEEA})
2026-12-12T17:39:08+0300 | INFO     | Всего объектов в модели IModel: 14
2026-12-12T17:39:08+0300 | INFO     | [STAGE 1] Найден актив Top_Secret | ID=100016 | Name="Стена: 200,00 мм" | Encryption_Status=None
2026-12-12T17:39:08+0300 | WARNING  | [STAGE 2] УЯЗВИМОСТЬ | ID=100016 | Name="Стена: 200,00 мм" | issue="Missing Encryption" (текущее значение: None)
2026-12-12T17:39:08+0300 | INFO     | [STAGE 1] Найден актив Top_Secret | ID=100017 | Name="Стена: 200,00 мм" | Encryption_Status=None
2026-12-12T17:39:08+0300 | WARNING  | [STAGE 2] УЯЗВИМОСТЬ | ID=100017 | Name="Стена: 200,00 мм" | issue="Missing Encryption" (текущее значение: None)
2026-12-12T17:39:08+0300 | INFO     | [STAGE 1] Найден актив Top_Secret | ID=100019 | Name="Стена: 200,00 мм" | Encryption_Status=AES-256
2026-12-12T17:39:08+0300 | INFO     | [STAGE 1] Найден актив Top_Secret | ID=100021 | Name="Стена: 200,00 мм" | Encryption_Status=AES-256
2026-12-12T17:39:08+0300 | INFO     | Итоги аудита: всего объектов=14 | Top_Secret=4 | уязвимых=2
2026-12-12T17:39:08+0300 | INFO     | Отчёт сохранён (UTF-8 без BOM): E:\modelrenga\report.json
2026-12-12T17:39:08+0300 | INFO     | Контрольная сумма SHA-256 (E:\modelrenga\report.sha256): 9758811230e89acafb6dcbe085f235a6dbcf977fc3468334218fbc0b6890e1b7
```

### 4.2. Обнаружение несанкционированной подмены `report.json` (Этап 3)
Вывод в `stdout`:
```text
[SECURITY ALERT] Отчет был скомпрометирован!
```
Запись в `security_audit.log`:
```text
2026-12-12T17:39:08+0300 | CRITICAL | [SECURITY ALERT] Отчет был скомпрометирован! (Несовпадение SHA-256: ожидалось 9758811230e89acafb6dcbe085f235a6dbcf977fc3468334218fbc0b6890e1b7, вычислено a7aadd2cb4ae08f9d0538baf210243c1d6fcb6df57b447f93ced65aa3dc67580)
```

### 4.3. Резервное копирование, транзакционное исправление `IOperation` («было → стало») и идемпотентность (Этап 4 + Бонус)
```text
2026-12-12T17:39:08+0300 | INFO     | Проверка целостности УСПЕШНА: SHA-256 совпадает (9758811230e89acafb6dcbe085f235a6dbcf977fc3468334218fbc0b6890e1b7)
2026-12-12T17:39:09+0300 | INFO     | [BACKUP] Создана резервная копия v002 (pre-remediation): security_audit_model.v002.20261212T143909Z.pre-remediation.rnp | SHA-256=f6699bf029dc52982649f67c0d0dd0e3ef1dfde2417e89a3a045febcdf10f2c6
2026-12-12T17:39:09+0300 | INFO     | Транзакция IOperation.Start() открыта для обновления 2 объектов.
2026-12-12T17:39:09+0300 | INFO     | Транзакция IOperation.Apply() успешно зафиксирована.
2026-12-12T17:39:09+0300 | INFO     | [AUDIT] REMEDIATED | ID=100016 | Name="Стена: 200,00 мм" | Encryption_Status: было="None" -> стало="AES-256"
2026-12-12T17:39:09+0300 | INFO     | [AUDIT] REMEDIATED | ID=100017 | Name="Стена: 200,00 мм" | Encryption_Status: было="None" -> стало="AES-256"
2026-12-12T17:39:09+0300 | INFO     | Итог безопасного устранения: обновлено=2 | пропущено (идемпотентно)=0 | всего по отчёту=2
2026-12-12T17:39:09+0300 | INFO     | [AUDIT] IDEMPOTENT SKIP | ID=100016 | Name="Стена: 200,00 мм" | Encryption_Status: было="AES-256" -> стало="AES-256" (изменение не требуется)
2026-12-12T17:39:09+0300 | INFO     | [AUDIT] IDEMPOTENT SKIP | ID=100017 | Name="Стена: 200,00 мм" | Encryption_Status: было="AES-256" -> стало="AES-256" (изменение не требуется)
2026-12-12T17:39:09+0300 | INFO     | Идемпотентный запуск завершён: все 2 объектов из отчёта уже имеют Encryption_Status="AES-256". Транзакция не требуется.
```

### 4.4. Блокировка поддельного отчёта (объект без `Top_Secret`) и детекция ручных правок модели валидатором
```text
2026-12-12T17:39:10+0300 | WARNING  | [VALIDATOR] Обнаружено несоответствие: Рассинхронизация отчёта с моделью: свойства Encryption_Status уже изменены в модели для [{'id': 100016, 'name': 'Стена: 200,00 мм'}, {'id': 100017, 'name': 'Стена: 200,00 мм'}] (требуется перегенерация отчёта)
2026-12-12T17:39:10+0300 | ERROR    | ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: у объекта ID=100023 в модели Renga свойство Security_Level не равно 'Top_Secret'.
2026-12-12T17:39:10+0300 | CRITICAL | [SECURITY ALERT] Отчет был скомпрометирован! (Повреждение структуры/кодировки JSON: Expecting property name enclosed in double quotes: line 1 column 2 (char 1))
```

---

## 5. Доказательная база соответствия ГОСТ Р 56939-2024

| Пункт ГОСТ Р 56939-2024 | Процесс / Требование безопасной разработки | Реализованные технические меры в проекте | Модуль / Функция и способ верификации |
|---|---|---|---|
| **п. 5.3** | Проектирование архитектуры и мер защиты информации (валидация входных данных, контроль целостности, атомарность изменений) | 1. Криптографическая проверка канонического SHA-256 (`hmac.compare_digest`) и запрет UTF-8 BOM / дубликатов ключей JSON до чтения данных.<br>2. Строгая проверка JSON-схемы `Report_Contract.md` (`validate_report_schema`).<br>3. Предварительная сверка каждого `id` в живой модели Renga: существование объекта и обязательное равенство `Security_Level == "Top_Secret"`.<br>4. Атомарное применение изменений строго внутри транзакции `IOperation` (`Start()` / `Apply()`) с автоматическим откатом `Rollback()` при сбое.<br>5. Автоматическое создание SHA-256-верифицируемой резервной копии `.rnp` перед модификацией. | `integrity.py`: `verify_report_integrity()`, `validate_report_schema()`<br>`remediator.py`: `run_safe_remediation()`<br>`backup.py`: `BackupManager.create_backup()`<br>Тесты: `test_stage3_*`, `test_stage4_*` |
| **п. 5.5** | Безопасное кодирование и обеспечение идемпотентности / детерминированности | 1. Повторный запуск `remediate` проверяет текущие значения `Encryption_Status`: объекты с уже установленным `AES-256` пропускаются без дублирования транзакций и ошибок.<br>2. Детерминированная сортировка объектов по `id` и рекурсивная сортировка ключей при канонизации JSON.<br>3. Использование исключительно типизированных интерфейсов свойств `IPropertyManager` / `IPropertyContainer`. | `remediator.py`: блок проверки `IDEMPOTENT SKIP`<br>`auditor.py`: `run_security_audit()`<br>Тесты: `TestLiveRengaIntegration` (двойной запуск `run_safe_remediation`) |
| **п. 5.8** | Безопасная обработка ошибок и исключительных ситуаций (отказ в безопасное состояние — *fail-secure*) | 1. Перехват ошибок COM (`pywintypes.com_error`), закрытого проекта (`HasProject() == False`), отсутствующих свойств в проекте, отсутствующих файлов (`FileNotFoundError`), некорректной кодировки и битого JSON (`JSONDecodeError`, `UnicodeDecodeError`).<br>2. Гарантированный вызов `IOperation.Rollback()` в блоке `except` при любом сбое записи свойства.<br>3. Отсутствие необработанных аварийных падений процесса. | `renga_client.py`: `RengaClient`<br>`remediator.py`: `try ... except` вокруг `IOperation`<br>`auditor.py`: штатный выход при закрытом проекте<br>Тесты: `test_stage1_*`, `test_stage4_*` |
| **п. 5.18** | Верификация, тестирование безопасности и валидация результатов | 1. Набор модульных тестов (mock COM) для граничных и негативных сценариев (пустые строки, пробелы, `nOnE`, `Object_<id>`, BOM-атака, дублирование ключей JSON, сбой COM посередине транзакции, подмена `Security_Level`).<br>2. Сквозной интеграционный тест на живом COM-сервере Renga и модели `security_audit_model.rnp`.<br>3. Автоматический кросс-валидатор `validator.py`, выявляющий расхождение между `report.json` и живой моделью `.rnp` (добавление новых объектов `Top_Secret`, ручное изменение свойств). | `tests/test_security_quest.py`<br>`validator.py`: `validate_report_and_model()`<br>Команды: `python -m unittest discover -s tests -v`, `python renga_security.py validate` |
| **п. 5.20** | Аудит событий безопасности, регистрация действий и эксплуатационная документация | 1. Непрерывная запись журнала аудита `security_audit.log` в `UTF-8` с метками времени `ISO-8601`, уровнями критичности и фиксацией состояния **«было → стало»** по каждому объекту (`ID`, `Name`, старое и новое значение `Encryption_Status`).<br>2. Регистрация критических инцидентов `[SECURITY ALERT] Отчет был скомпрометирован!` и отказов валидации.<br>3. Ведение манифеста версий резервных копий `backups/manifest.json` с SHA-256 хешами моделей и эксплуатационная документация в `README.md`. | `logger.py`: `setup_logger()`<br>`security_audit.log`<br>`backups/manifest.json`<br>`README.md` |
