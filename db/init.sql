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
