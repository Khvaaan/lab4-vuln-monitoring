import argparse
import json
import subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path

from common import PROJECT_ROOT, db_connect, get_os_info


RESULTS_DIR = PROJECT_ROOT / "results"
OSV_RESULTS_DIR = RESULTS_DIR / "osv"


def parse_dt(value):
    if not value:
        return None

    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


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


def find_latest_sbom() -> Path:
    files = sorted(RESULTS_DIR.glob("*sbom*.cdx.json"))

    if not files:
        raise FileNotFoundError("Не найден SBOM-файл вида results/*sbom*.cdx.json")

    return files[-1]


def run_osv_scanner(sbom_path: Path) -> Path:
    OSV_RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = OSV_RESULTS_DIR / f"osv-result-{timestamp}.json"

    command = [
        "osv-scanner",
        "scan",
        "--format",
        "json",
        "--output-file",
        str(output_path),
        "-L",
        str(sbom_path),
    ]

    completed = subprocess.run(command)

    # osv-scanner может вернуть код 1, если уязвимости найдены.
    # Для нашей задачи это не ошибка, если JSON-результат был создан.
    if completed.returncode not in (0, 1):
        raise subprocess.CalledProcessError(completed.returncode, command)

    if not output_path.exists():
        raise FileNotFoundError(f"OSV result file was not created: {output_path}")

    return output_path


def load_osv_result(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def normalize_severity(value) -> str:
    if value is None:
        return "UNKNOWN"

    raw = str(value).strip().upper()

    if not raw:
        return "UNKNOWN"

    if raw in {"CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"}:
        return "MEDIUM" if raw == "MODERATE" else raw

    try:
        score = float(raw)
    except ValueError:
        return "UNKNOWN"

    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"

    return "UNKNOWN"


def build_group_severity_map(package_item: dict) -> dict:
    severity_map = {}

    for group in package_item.get("groups", []):
        severity = normalize_severity(group.get("max_severity"))

        for vuln_id in group.get("ids", []):
            severity_map[vuln_id] = severity

        for alias in group.get("aliases", []):
            severity_map[alias] = severity

    return severity_map


def get_vulnerability_severity(vuln: dict, severity_map: dict) -> str:
    vuln_id = vuln.get("id")

    if vuln_id in severity_map:
        return severity_map[vuln_id]

    for alias in vuln.get("aliases", []):
        if alias in severity_map:
            return severity_map[alias]

    return "UNKNOWN"


def upsert_vulnerability(cursor, vuln: dict, severity: str) -> int:
    aliases = vuln.get("aliases", [])

    cursor.execute(
        """
        INSERT INTO vulnerabilities (
            vuln_id,
            summary,
            details,
            severity,
            aliases,
            published,
            modified
        )
        VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s)
        ON CONFLICT (vuln_id)
        DO UPDATE SET
            summary = EXCLUDED.summary,
            details = EXCLUDED.details,
            severity = EXCLUDED.severity,
            aliases = EXCLUDED.aliases,
            published = EXCLUDED.published,
            modified = EXCLUDED.modified
        RETURNING id;
        """,
        (
            vuln.get("id"),
            vuln.get("summary"),
            vuln.get("details"),
            severity,
            json.dumps(aliases, ensure_ascii=False),
            parse_dt(vuln.get("published")),
            parse_dt(vuln.get("modified")),
        ),
    )

    return cursor.fetchone()[0]


def insert_vulnerability_scan(cursor, asset_id: int, sbom_path: str, result_path: Path, counts: Counter) -> int:
    total = sum(counts.values())

    cursor.execute(
        """
        INSERT INTO vulnerability_scans (
            asset_id,
            scanner,
            sbom_path,
            result_path,
            total_vulnerabilities,
            critical_count,
            high_count,
            medium_count,
            low_count,
            unknown_count
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id;
        """,
        (
            asset_id,
            "osv-scanner",
            sbom_path,
            str(result_path),
            total,
            counts.get("CRITICAL", 0),
            counts.get("HIGH", 0),
            counts.get("MEDIUM", 0) + counts.get("MODERATE", 0),
            counts.get("LOW", 0),
            counts.get("UNKNOWN", 0),
        ),
    )

    return cursor.fetchone()[0]


def insert_package_vulnerability(cursor, scan_id: int, vulnerability_id: int, package: dict, vuln: dict):
    affected = vuln.get("affected", [])
    package_purl = None

    if affected:
        package_purl = affected[0].get("package", {}).get("purl")

    cursor.execute(
        """
        INSERT INTO package_vulnerabilities (
            vulnerability_scan_id,
            vulnerability_id,
            package_name,
            package_version,
            package_ecosystem,
            package_purl
        )
        VALUES (%s, %s, %s, %s, %s, %s);
        """,
        (
            scan_id,
            vulnerability_id,
            package.get("name"),
            package.get("version"),
            package.get("ecosystem"),
            package_purl,
        ),
    )


def save_osv_result_to_db(result_path: Path, sbom_path: str):
    data = load_osv_result(result_path)
    os_info = get_os_info()

    vuln_rows = []

    for result in data.get("results", []):
        for package_item in result.get("packages", []):
            package = package_item.get("package", {})
            severity_map = build_group_severity_map(package_item)

            for vuln in package_item.get("vulnerabilities", []):
                severity = get_vulnerability_severity(vuln, severity_map)

                vuln_rows.append(
                    {
                        "package": package,
                        "vulnerability": vuln,
                        "severity": severity,
                    }
                )

    counts = Counter(row["severity"] for row in vuln_rows)

    with db_connect() as conn:
        with conn.cursor() as cursor:
            asset_id = upsert_asset(cursor, os_info)
            scan_id = insert_vulnerability_scan(cursor, asset_id, sbom_path, result_path, counts)

            for row in vuln_rows:
                vulnerability_id = upsert_vulnerability(
                    cursor,
                    row["vulnerability"],
                    row["severity"],
                )

                insert_package_vulnerability(
                    cursor,
                    scan_id,
                    vulnerability_id,
                    row["package"],
                    row["vulnerability"],
                )

        conn.commit()

    print(f"OSV result: {result_path}")
    print(f"SBOM: {sbom_path}")
    print(f"Scan ID: {scan_id}")
    print(f"Total vulnerabilities: {len(vuln_rows)}")
    print(f"By severity: {dict(counts)}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sbom", help="Path to CycloneDX SBOM file")
    parser.add_argument("--result", help="Use existing OSV result JSON instead of running scanner")

    args = parser.parse_args()

    if args.result:
        result_path = Path(args.result)
        sbom_path = args.sbom or ""
    else:
        sbom_path_obj = Path(args.sbom) if args.sbom else find_latest_sbom()
        result_path = run_osv_scanner(sbom_path_obj)
        sbom_path = str(sbom_path_obj)

    save_osv_result_to_db(result_path, sbom_path)


if __name__ == "__main__":
    main()
