# Лабораторная работа №4 — Работа с уязвимостями

## Тема

Развёртывание системы мониторинга, инвентаризация ОС Fedora 40, поиск уязвимостей и настройка алертов.

## Используемая ОС

```text
Fedora Linux 40 Workstation Edition
Architecture: x86_64
Hostname: fedora
```

## Общая схема

```text
Fedora 40 VM
├── Node Exporter
├── CdxGen
├── OSV-Scanner
├── Python agents
│   ├── cdxgen_scan.py
│   └── osv_scan.py
├── systemd timers
│   ├── cdxgen-scan.timer
│   └── osv-scan.timer
└── Docker Compose
    ├── Prometheus
    ├── Grafana
    ├── PostgreSQL
    └── SQL Exporter
```

## Выполненные задания

### Задание 1. Поднятие системы мониторинга

Были развёрнуты:

* **Node Exporter** — установлен напрямую на Fedora 40 как systemd-сервис;
* **Prometheus** — запущен в Docker;
* **Grafana** — запущена в Docker;
* **PostgreSQL** — используется как БД для результатов сканирования;
* **SQL Exporter** — отдаёт данные из PostgreSQL в формате Prometheus-метрик.

Prometheus собирает метрики:

```text
node_exporter: 192.168.0.116:9100
prometheus: prometheus:9090
sql_exporter: sql_exporter:9399
```

Grafana доступна на порту:

```text
http://192.168.0.116:3000
```

Prometheus доступен на порту:

```text
http://192.168.0.116:9090
```

---

### Задание 2. Сканирование системы через CdxGen

Для инвентаризации Fedora 40 использовался **CdxGen**.

CdxGen формирует SBOM-файл ОС в формате **CycloneDX JSON**. Для совместимости с OSV-Scanner SBOM генерируется в формате CycloneDX `1.6` и сохраняется с расширением `.cdx.json`.

Пример команды:

```bash
sudo cdxgen -t os --spec-version 1.6 -o results/fedora40-sbom.cdx.json /
```

Для обработки результатов был написан Python-агент:

```text
agent/cdxgen_scan.py
```

Он выполняет следующие действия:

1. запускает CdxGen;
2. создаёт SBOM-файл Fedora 40;
3. читает массив `components`;
4. получает информацию об ОС из `/etc/os-release`;
5. получает уникальный ID ассета из `/etc/machine-id`;
6. записывает данные в PostgreSQL.

Данные сохраняются в таблицы:

```text
assets      — информация об ОС и ассете
os_scans    — информация о запусках CdxGen
packages    — список найденных компонентов/пакетов
```

Последний успешный CdxGen-скан:

```text
Scan ID: 55
Components in SBOM: 11006
```

Для регулярного запуска настроен systemd timer:

```text
systemd/cdxgen-scan.service
systemd/cdxgen-scan.timer
```

Timer запускает новый скан через 5 минут после завершения предыдущего:

```text
OnUnitInactiveSec=5min
```

Такой вариант выбран потому, что полный OS-скан Fedora может выполняться дольше 5 минут.

---

### Задание 3. Поиск уязвимостей через OSV-Scanner

Для поиска уязвимостей использовался **OSV-Scanner 2.3.8**.

OSV-Scanner проверяет SBOM-файл, созданный CdxGen:

```bash
osv-scanner scan \
  --format json \
  --output-file results/osv/osv-result.json \
  -L results/fedora40-sbom.cdx.json
```

Для обработки результатов был написан Python-агент:

```text
agent/osv_scan.py
```

Он выполняет следующие действия:

1. берёт последний SBOM-файл;
2. запускает OSV-Scanner;
3. сохраняет JSON-результат;
4. парсит найденные пакеты и уязвимости;
5. нормализует уровни критичности;
6. записывает данные в PostgreSQL.

База данных была расширена таблицами:

```text
vulnerability_scans      — информация о запусках OSV-Scanner
vulnerabilities          — справочник найденных уязвимостей
package_vulnerabilities  — связь уязвимостей с пакетами
```

Результат сканирования Fedora 40:

```text
Total vulnerabilities: 42
CRITICAL: 0
HIGH: 25
MEDIUM: 12
LOW: 4
UNKNOWN: 1
```

Для регулярного запуска настроен systemd timer:

```text
systemd/osv-scan.service
systemd/osv-scan.timer
```

Timer запускает новый OSV-скан через 5 минут после завершения предыдущего:

```text
OnUnitInactiveSec=5min
```

---

### Задание 4. Настройка алертов

В Grafana были настроены alert rules без отправки уведомлений в почту или мессенджеры.

Созданы heartbeat-алерты:

```text
CdxGen heartbeat missing
OSV heartbeat missing
```

Они используют выражения:

```promql
time() - lab4_cdxgen_last_scan_timestamp_seconds
```

```promql
time() - lab4_osv_last_scan_timestamp_seconds
```

Алерт срабатывает, если данные не обновлялись более 30 минут:

```text
Threshold: IS ABOVE 1800
Evaluation interval: 1m
```

Также настроены алерты по количеству уязвимостей:

```text
Critical vulnerabilities found
High vulnerabilities threshold exceeded
Medium vulnerabilities threshold exceeded
Low or unknown vulnerabilities threshold exceeded
```

Пороговые значения:

```text
CRITICAL >= 1
HIGH >= 3
MEDIUM >= 5
LOW + UNKNOWN >= 10
```

На момент проверки сработали алерты:

```text
High vulnerabilities threshold exceeded
Medium vulnerabilities threshold exceeded
```

Так как было найдено:

```text
HIGH: 25
MEDIUM: 12
```

---

## Метрики SQL Exporter

SQL Exporter отдаёт метрики из PostgreSQL в Prometheus.

### Метрики инвентаризации ОС

```text
lab4_os_info
lab4_installed_packages_count
lab4_cdxgen_last_scan_timestamp_seconds
```

### Метрики уязвимостей

```text
lab4_osv_last_scan_timestamp_seconds
lab4_vulnerabilities_total
lab4_vulnerabilities_by_severity
lab4_actual_vulnerability_info
```

---

## Grafana Dashboard

В Grafana создан dashboard с панелями:

```text
1. Последняя информация об ОС
2. Количество установленного ПО
3. Актуальные уязвимости на ассете
4. Количество уязвимостей по критичности
```

Используемые PromQL-запросы:

```promql
lab4_os_info
```

```promql
lab4_installed_packages_count
```

```promql
lab4_actual_vulnerability_info
```

```promql
lab4_vulnerabilities_by_severity
```

---

## Структура проекта

```text
lab4-vuln-monitoring/
├── agent/
│   ├── common.py
│   ├── cdxgen_scan.py
│   ├── osv_scan.py
│   └── requirements.txt
├── db/
│   └── init.sql
├── prometheus/
│   └── prometheus.yml
├── sql_exporter/
│   ├── sql_exporter.yml
│   └── collectors/
│       ├── lab4_os.collector.yml
│       └── lab4_vulns.collector.yml
├── systemd/
│   ├── cdxgen-scan.service
│   ├── cdxgen-scan.timer
│   ├── osv-scan.service
│   └── osv-scan.timer
├── docker-compose.yml
├── README.md
└── .gitignore
```

---

## Запуск инфраструктуры

### 1. Создать `.env`

```bash
cat > .env <<'EOF'
POSTGRES_DB=khvan_db
POSTGRES_USER=khvan
POSTGRES_PASSWORD=vkhvan
EOF
```

### 2. Запустить Docker Compose

```bash
docker compose up -d
```

### 3. Проверить контейнеры

```bash
docker compose ps
```

Ожидаемые контейнеры:

```text
lab4-prometheus
lab4-grafana
lab4-postgres
lab4-sql-exporter
```

### 4. Проверить Prometheus targets

```bash
curl -s http://localhost:9090/api/v1/targets | jq '.data.activeTargets[] | {job: .labels.job, health: .health}'
```

Ожидаемый результат:

```text
node_exporter  up
prometheus     up
sql_exporter   up
```

---

## Проверка systemd timers

```bash
systemctl status cdxgen-scan.timer --no-pager
systemctl status osv-scan.timer --no-pager
```

Ожидаемое состояние:

```text
active (waiting)
```

---

## Проверка данных в PostgreSQL

### CdxGen-сканы

```bash
docker exec lab4-postgres psql -U khvan -d khvan_db -c \
"SELECT id, scan_time, scanner, package_count, sbom_path FROM os_scans ORDER BY id DESC LIMIT 5;"
```

### OSV-сканы

```bash
docker exec lab4-postgres psql -U khvan -d khvan_db -c \
"SELECT id, scan_time, scanner, total_vulnerabilities, critical_count, high_count, medium_count, low_count, unknown_count FROM vulnerability_scans ORDER BY id DESC LIMIT 5;"
```

---

## Возникшие сложности

### CdxGen

Полный OS-скан Fedora выполнялся дольше 5 минут. Поэтому для timer был выбран параметр:

```text
OnUnitInactiveSec=5min
```

Это позволяет запускать новый скан через 5 минут после завершения предыдущего и не создавать параллельные процессы.

### OSV-Scanner

При установке возникли проблемы:

1. готовый архив с GitHub Releases был скачан некорректно;
2. установка через `go install` требовала более новую версию Go toolchain;
3. была отключена проверка checksum database через `GOSUMDB=off`.

Проблема была решена настройкой Go environment:

```bash
go env -w GOTOOLCHAIN=auto
go env -w GOSUMDB=sum.golang.org
go env -w GOPROXY=https://proxy.golang.org,direct
```

После этого OSV-Scanner был установлен успешно.

### CycloneDX 1.7

Первоначально CdxGen создавал SBOM в формате CycloneDX `1.7`, который OSV-Scanner не смог обработать. Поэтому генерация SBOM была переведена на CycloneDX `1.6`, а файлы стали сохраняться с расширением `.cdx.json`.

### Exit code OSV-Scanner

OSV-Scanner может возвращать exit code `1`, если найдены уязвимости. Для Python `subprocess.run(check=True)` это считалось ошибкой, хотя JSON-файл результата создавался корректно.

Проблема была решена обработкой кодов возврата:

```text
0 и 1 считаются допустимыми, если JSON-файл результата создан
```

---

## Итог

В результате работы была развёрнута система мониторинга и анализа уязвимостей для Fedora 40.

Реализовано:

```text
Node Exporter → Prometheus → Grafana
CdxGen → SBOM → PostgreSQL
OSV-Scanner → PostgreSQL
PostgreSQL → SQL Exporter → Prometheus → Grafana
Grafana Alert Rules
```

Полученные результаты:

```text
Последний CdxGen-скан: 11006 компонентов
Последний OSV-скан: 42 уязвимости
CRITICAL: 0
HIGH: 25
MEDIUM: 12
LOW: 4
UNKNOWN: 1
```
