import argparse
import os
import json
import subprocess
from datetime import datetime
from pathlib import Path

from common import PROJECT_ROOT, db_connect, get_os_info


RESULTS_DIR = PROJECT_ROOT / "results"


def generate_sbom() -> Path:
    RESULTS_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = RESULTS_DIR / f"fedora40-sbom-{timestamp}.cdx.json"

    command = [
        "cdxgen",
        "-t",
        "os",
        "--spec-version",
        "1.6",
        "-o",
        str(output_path),
        "/",
    ]

    if os.geteuid() != 0:
        command.insert(0, "sudo")

    subprocess.run(command, check=True)
    return output_path


def load_sbom(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def upsert_asset(cursor, os_info: dict) -> int:
    cursor.execute(
        """
        INSERT INTO assets (
            asset_uuid,
            hostname,
            os_name,
            os_version,
            os_id,
            os_version_id,
            os_pretty_name,
            architecture
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (asset_uuid)
        DO UPDATE SET
            hostname = EXCLUDED.hostname,
            os_name = EXCLUDED.os_name,
            os_version = EXCLUDED.os_version,
            os_id = EXCLUDED.os_id,
            os_version_id = EXCLUDED.os_version_id,
            os_pretty_name = EXCLUDED.os_pretty_name,
            architecture = EXCLUDED.architecture
        RETURNING id;
        """,
        (
            os_info["asset_uuid"],
            os_info["hostname"],
            os_info["os_name"],
            os_info["os_version"],
            os_info["os_id"],
            os_info["os_version_id"],
            os_info["os_pretty_name"],
            os_info["architecture"],
        ),
    )

    return cursor.fetchone()[0]


def insert_scan(cursor, asset_id: int, package_count: int, sbom_path: Path) -> int:
    cursor.execute(
        """
        INSERT INTO os_scans (
            asset_id,
            scanner,
            package_count,
            sbom_path
        )
        VALUES (%s, %s, %s, %s)
        RETURNING id;
        """,
        (
            asset_id,
            "cdxgen",
            package_count,
            str(sbom_path),
        ),
    )

    return cursor.fetchone()[0]


def normalize_component(component: dict) -> tuple:
    return (
        component.get("name"),
        component.get("version"),
        component.get("type"),
        component.get("purl"),
        component.get("bom-ref"),
    )


def insert_packages(cursor, scan_id: int, components: list[dict]) -> int:
    rows = []

    for component in components:
        name, version, package_type, purl, bom_ref = normalize_component(component)

        if not name:
            continue

        rows.append(
            (
                scan_id,
                name,
                version,
                package_type,
                purl,
                bom_ref,
            )
        )

    cursor.executemany(
        """
        INSERT INTO packages (
            scan_id,
            name,
            version,
            package_type,
            purl,
            bom_ref
        )
        VALUES (%s, %s, %s, %s, %s, %s);
        """,
        rows,
    )

    return len(rows)


def save_sbom_to_db(sbom_path: Path) -> None:
    sbom = load_sbom(sbom_path)
    components = sbom.get("components", [])
    os_info = get_os_info()

    with db_connect() as conn:
        with conn.cursor() as cursor:
            asset_id = upsert_asset(cursor, os_info)
            scan_id = insert_scan(cursor, asset_id, len(components), sbom_path)
            inserted_packages = insert_packages(cursor, scan_id, components)

        conn.commit()

    print(f"SBOM: {sbom_path}")
    print(f"Asset: {os_info['hostname']} / {os_info['asset_uuid']}")
    print(f"Scan ID: {scan_id}")
    print(f"Components in SBOM: {len(components)}")
    print(f"Packages inserted: {inserted_packages}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--sbom",
        help="Use existing SBOM file instead of generating a new one",
    )

    args = parser.parse_args()

    if args.sbom:
        sbom_path = Path(args.sbom)
    else:
        sbom_path = generate_sbom()

    save_sbom_to_db(sbom_path)


if __name__ == "__main__":
    main()
