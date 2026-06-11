# Лабораторная работа №4

Дистрибутив: Fedora 40 Workstation Edition

## Задание 1. Базовый мониторинг

Развернуты компоненты:
- Node Exporter установлен на Fedora 40 как systemd-сервис;
- Prometheus запущен в Docker;
- Grafana запущена в Docker.

Node Exporter отдает метрики на порту 9100.
Prometheus доступен на порту 9090.
Grafana доступна на порту 3000.

Prometheus собирает метрики с Node Exporter.
В Grafana подключен Prometheus datasource и импортирован dashboard Node Exporter Full.
