import os
import platform
import socket
from pathlib import Path

import psycopg2
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def load_config():
    load_dotenv(PROJECT_ROOT / ".env")

    return {
        "dbname": os.getenv("POSTGRES_DB"),
        "user": os.getenv("POSTGRES_USER"),
        "password": os.getenv("POSTGRES_PASSWORD"),
        "host": os.getenv("POSTGRES_HOST", "localhost"),
        "port": int(os.getenv("POSTGRES_PORT", "5432")),
    }


def db_connect():
    return psycopg2.connect(**load_config())


def read_os_release():
    data = {}

    with open("/etc/os-release", "r", encoding="utf-8") as f:
        for line in f:
            if "=" not in line:
                continue

            key, value = line.strip().split("=", 1)
            data[key] = value.strip('"')

    return data


def get_asset_uuid():
    machine_id_path = Path("/etc/machine-id")

    if machine_id_path.exists():
        return machine_id_path.read_text(encoding="utf-8").strip()

    return socket.gethostname()


def get_os_info():
    os_release = read_os_release()

    return {
        "asset_uuid": get_asset_uuid(),
        "hostname": socket.gethostname(),
        "os_name": os_release.get("NAME"),
        "os_version": os_release.get("VERSION"),
        "os_id": os_release.get("ID"),
        "os_version_id": os_release.get("VERSION_ID"),
        "os_pretty_name": os_release.get("PRETTY_NAME"),
        "architecture": platform.machine(),
    }
