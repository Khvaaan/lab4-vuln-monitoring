CREATE TABLE IF NOT EXISTS assets (
    id SERIAL PRIMARY KEY,
    asset_uuid TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    os_name TEXT,
    os_version TEXT,
    os_id TEXT,
    os_version_id TEXT,
    os_pretty_name TEXT,
    architecture TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS os_scans (
    id SERIAL PRIMARY KEY,
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    scan_time TIMESTAMP NOT NULL DEFAULT NOW(),
    scanner TEXT NOT NULL,
    package_count INTEGER NOT NULL DEFAULT 0,
    sbom_path TEXT
);

CREATE TABLE IF NOT EXISTS packages (
    id SERIAL PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES os_scans(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT,
    package_type TEXT,
    purl TEXT,
    bom_ref TEXT
);

CREATE INDEX IF NOT EXISTS idx_os_scans_asset_time
ON os_scans(asset_id, scan_time DESC);

CREATE INDEX IF NOT EXISTS idx_packages_scan_id
ON packages(scan_id);

CREATE TABLE IF NOT EXISTS vulnerability_scans (
    id SERIAL PRIMARY KEY,
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    scan_time TIMESTAMP NOT NULL DEFAULT NOW(),
    scanner TEXT NOT NULL,
    sbom_path TEXT,
    result_path TEXT,
    total_vulnerabilities INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    unknown_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id SERIAL PRIMARY KEY,
    vuln_id TEXT NOT NULL UNIQUE,
    summary TEXT,
    details TEXT,
    severity TEXT,
    aliases JSONB,
    published TIMESTAMP NULL,
    modified TIMESTAMP NULL
);

CREATE TABLE IF NOT EXISTS package_vulnerabilities (
    id SERIAL PRIMARY KEY,
    vulnerability_scan_id INTEGER NOT NULL REFERENCES vulnerability_scans(id) ON DELETE CASCADE,
    vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id),
    package_name TEXT NOT NULL,
    package_version TEXT,
    package_ecosystem TEXT,
    package_purl TEXT,
    found_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vulnerability_scans_time
ON vulnerability_scans(scan_time DESC);

CREATE INDEX IF NOT EXISTS idx_package_vulnerabilities_scan
ON package_vulnerabilities(vulnerability_scan_id);

CREATE INDEX IF NOT EXISTS idx_package_vulnerabilities_package
ON package_vulnerabilities(package_name, package_version);
