#!/usr/bin/env python3
"""
CyberArk PostgreSQL Database Onboarding Automation (CSV-driven)
================================================================
Reads database targets from a CSV file and automates:
  1. Register PostgreSQL DSN in Windows ODBC Driver Manager
  2. Create database account in PVWA with the ODBC DSN
  3. Create strong account in SIA for vaulted DB access
  4. Create recurring password rotation policy

CSV Format (see databases_sample.csv):
  db_host,db_port,db_name,db_username,db_password,odbc_dsn_name,description
  Note: db_password is required for every row.

Usage:
  python3 cyberark_postgres_onboard.py --csv databases.csv
  python3 cyberark_postgres_onboard.py --csv databases.csv --dry-run
  python3 cyberark_postgres_onboard.py --csv databases.csv --safe DB_Postgres_Prod --platform PostgreSQL

Environment Variables:
  CYBERARK_TENANT          Tenant ID
  CYBERARK_CLIENT_ID       Service user client ID
  CYBERARK_CLIENT_SECRET   Service user password
"""

import requests
import json
import csv
import sys
import os
import argparse
import time
import logging
from datetime import datetime
from pathlib import Path

# =============================================================================
# LOGGING
# =============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger("cyberark-onboard")


# =============================================================================
# CYBERARK API CLIENT
# =============================================================================

class CyberArkClient:
    """CyberArk Privilege Cloud API client with auto-refresh."""

    def __init__(self, tenant_id, client_id, client_secret):
        self.identity_url = f"https://{tenant_id}.id.cyberark.cloud"
        self.pvwa_url = f"https://{tenant_id}.privilegecloud.cyberark.cloud"
        self.api_base = f"{self.pvwa_url}/PasswordVault/API"
        self.client_id = client_id
        self.client_secret = client_secret
        self.token = None
        self.token_expires = 0
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})

    def authenticate(self):
        log.info("Authenticating to CyberArk Identity...")
        resp = self.session.post(
            f"{self.identity_url}/oauth2/platformtoken",
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        resp.raise_for_status()
        data = resp.json()
        self.token = data["access_token"]
        self.token_expires = time.time() + data.get("expires_in", 3600) - 60
        self.session.headers.update({"Authorization": f"Bearer {self.token}"})
        log.info("✓ Authenticated successfully")

    def _ensure_auth(self):
        if not self.token or time.time() >= self.token_expires:
            self.authenticate()

    def _request(self, method, path, json_data=None, params=None, retries=2):
        self._ensure_auth()
        url = f"{self.api_base}{path}"
        for attempt in range(retries + 1):
            resp = self.session.request(method, url, json=json_data, params=params)
            if resp.status_code == 401 and attempt < retries:
                log.warning("Token expired, re-authenticating...")
                self.authenticate()
                continue
            if resp.status_code == 429:
                wait = int(resp.headers.get("Retry-After", 30))
                log.warning(f"Rate limited, waiting {wait}s...")
                time.sleep(wait)
                continue
            resp.raise_for_status()
            if resp.content and resp.status_code != 204:
                return resp.json()
            return None
        resp.raise_for_status()

    def get(self, path, **params):
        return self._request("GET", path, params=params)

    def post(self, path, data=None):
        return self._request("POST", path, json_data=data)

    def patch(self, path, data=None):
        return self._request("PATCH", path, json_data=data)

    def delete(self, path):
        return self._request("DELETE", path)


# =============================================================================
# CSV LOADER
# =============================================================================

def load_databases_from_csv(csv_path):
    """
    Load database configs from CSV.

    Required columns: db_host, db_port, db_name, db_username, odbc_dsn_name
    Optional columns: db_password, description, safe_name, platform_id
    """
    databases = []
    csv_path = Path(csv_path)

    if not csv_path.exists():
        log.error(f"CSV file not found: {csv_path}")
        sys.exit(1)

    with open(csv_path, newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)

        # Validate required columns
        required = {"db_host", "db_port", "db_name", "db_username", "db_password", "odbc_dsn_name"}
        if not required.issubset(set(reader.fieldnames or [])):
            missing = required - set(reader.fieldnames or [])
            log.error(f"CSV missing required columns: {missing}")
            log.error(f"Required: {required}")
            sys.exit(1)

        for i, row in enumerate(reader, start=2):  # line 2 = first data row
            # Strip whitespace from all values
            row = {k.strip(): v.strip() if v else "" for k, v in row.items()}

            # Validate required fields
            for field in required:
                if not row.get(field):
                    log.error(f"Row {i}: missing required field '{field}'")
                    sys.exit(1)

            # Type coercion
            row["db_port"] = int(row.get("db_port", 5432))
            row["description"] = row.get("description", f"{row['db_name']} on {row['db_host']}")

            # Optional per-row overrides
            row["safe_name"] = row.get("safe_name", "")
            row["platform_id"] = row.get("platform_id", "")

            databases.append(row)

    log.info(f"Loaded {len(databases)} database(s) from {csv_path}")
    return databases


# =============================================================================
# HELPERS
# =============================================================================




# =============================================================================
# STEP 1: ODBC DSN REGISTRATION (Generates PowerShell script)
# =============================================================================

def generate_odbc_script(db, odbc_driver, ssl_mode, output_dir):
    """Generate a PowerShell script to register ODBC System DSN."""
    dsn = db["odbc_dsn_name"]
    script = f"""#Requires -RunAsAdministrator
# ODBC DSN Registration: {dsn}
# Generated: {datetime.now().isoformat()}
# Database: {db['db_name']} @ {db['db_host']}:{db['db_port']}
$ErrorActionPreference = "Stop"

$DSN    = "{dsn}"
$Driver = "{odbc_driver}"
$Reg    = "HKLM:\\SOFTWARE\\ODBC\\ODBC.INI"

# Verify driver installed
$drvPath = "HKLM:\\SOFTWARE\\ODBC\\ODBCINST.INI\\$Driver"
if (-not (Test-Path $drvPath)) {{
    Write-Error "Driver '$Driver' not found. Install PostgreSQL ODBC driver."
    exit 1
}}
$drvDll = (Get-ItemProperty $drvPath).Driver
Write-Host "[ODBC] Driver: $drvDll" -ForegroundColor Green

# Remove existing DSN if present
if (Test-Path "$Reg\\$DSN") {{
    Remove-Item "$Reg\\$DSN" -Recurse -Force
    Remove-ItemProperty "$Reg\\ODBC Data Sources" -Name $DSN -ErrorAction SilentlyContinue
    Write-Host "[ODBC] Removed existing DSN: $DSN" -ForegroundColor Yellow
}}

# Create DSN
New-Item "$Reg\\$DSN" -Force | Out-Null
$props = @{{
    Driver               = $drvDll
    Description          = "{db['description']}"
    Servername           = "{db['db_host']}"
    Port                 = "{db['db_port']}"
    Database             = "{db['db_name']}"
    Username             = "{db['db_username']}"
    SSLMode              = "{ssl_mode}"
    ReadOnly             = "0"
    Protocol             = "7.4-1"
    ByteaAsLongVarBinary = "1"
    MaxVarcharSize       = "255"
    MaxLongVarcharSize   = "8190"
    BoolsAsChar          = "1"
}}
foreach ($p in $props.GetEnumerator()) {{
    Set-ItemProperty "$Reg\\$DSN" -Name $p.Key -Value $p.Value
}}

# Register in data sources
$dsReg = "$Reg\\ODBC Data Sources"
if (-not (Test-Path $dsReg)) {{ New-Item $dsReg -Force | Out-Null }}
Set-ItemProperty $dsReg -Name $DSN -Value $Driver

# Verify
$v = Get-ItemProperty "$Reg\\$DSN"
if ($v.Servername -eq "{db['db_host']}" -and $v.Database -eq "{db['db_name']}") {{
    Write-Host "[ODBC] ✓ DSN '$DSN' registered: {db['db_host']}:{db['db_port']}/{db['db_name']}" -ForegroundColor Green
}} else {{
    Write-Error "[ODBC] ✗ Verification FAILED"
}}
"""
    filename = f"register_odbc_{dsn}.ps1"
    filepath = Path(output_dir) / filename
    filepath.write_text(script)
    log.info(f"[ODBC] ✓ Script generated: {filepath}")
    return str(filepath)


# =============================================================================
# STEP 2: CREATE PVWA ACCOUNT
# =============================================================================

def ensure_safe(client, safe_name, cpm_name):
    """Create safe if it doesn't exist. Returns safe object."""
    try:
        return client.get(f"/Safes/{safe_name}")
    except requests.HTTPError as e:
        if e.response.status_code == 404:
            log.info(f"[SAFE] Creating safe '{safe_name}'...")
            return client.post("/Safes/", {
                "safeName": safe_name,
                "description": f"PostgreSQL database accounts - auto-provisioned",
                "managingCPM": cpm_name,
                "numberOfDaysRetention": 30,
                "oLACEnabled": False,
                "autoPurgeEnabled": False
            })
        raise


def create_pvwa_account(client, db, safe_name, platform_id):
    """Create privileged account in PVWA. Idempotent — skips if exists."""
    host = db["db_host"]
    user = db["db_username"]
    dsn  = db["odbc_dsn_name"]

    # Check existing
    existing = client.get("/Accounts", search=user, filter=f"safeName eq {safe_name}")
    for acct in (existing or {}).get("value", []):
        if acct.get("address") == host and acct.get("userName") == user:
            log.info(f"[PVWA] Account exists: {acct['id']} ({user}@{host}) — skipping")
            return acct

    password = db.get("db_password", "")
    if not password:
        log.error(f"Row {host}/{user}: db_password is required but empty")
        raise ValueError(f"Missing db_password for {user}@{host}")
    account_name = f"Database-{platform_id}-{host}-{user}"

    account = client.post("/Accounts", {
        "name": account_name,
        "address": host,
        "userName": user,
        "platformId": platform_id,
        "safeName": safe_name,
        "secretType": "password",
        "secret": password,
        "platformAccountProperties": {
            "DSN": dsn,
            "Port": str(db["db_port"]),
            "Database": db["db_name"],
            "Notes": f"ODBC DSN: {dsn}. Onboarded: {datetime.now().isoformat()}"
        },
        "secretManagement": {"automaticManagementEnabled": True}
    })

    log.info(f"[PVWA] ✓ Account created: {account['id']} | {account_name} | safe={safe_name} | DSN={dsn}")
    return account


# =============================================================================
# STEP 3: SIA STRONG ACCOUNT (VAULTED ACCESS)
# =============================================================================

def configure_sia_account(client, db, pvwa_account, safe_name):
    """Link PVWA account for SIA vaulted database access."""
    account_id = pvwa_account["id"]

    # Patch SIA properties onto the account
    try:
        client.patch(f"/Accounts/{account_id}", [
            {"op": "replace", "path": "/platformAccountProperties/DSN",            "value": db["odbc_dsn_name"]},
            {"op": "add",     "path": "/platformAccountProperties/SIAEnabled",     "value": "True"},
            {"op": "add",     "path": "/platformAccountProperties/ConnectionType", "value": "ODBC"}
        ])
        log.info(f"[SIA] ✓ Account {account_id} updated with SIA properties")
    except requests.HTTPError:
        log.warning(f"[SIA] Could not update platform properties — may need platform customization")

    # Grant connector service accounts access to the safe
    svc_perms = {
        "useAccounts": True, "retrieveAccounts": True, "listAccounts": True,
        "addAccounts": False, "updateAccountContent": False, "updateAccountProperties": False,
        "initiateCPMAccountManagementOperations": False, "specifyNextAccountContent": False,
        "renameAccounts": False, "deleteAccounts": False, "unlockAccounts": False,
        "manageSafe": False, "manageSafeMembers": False, "backupSafe": False,
        "viewAuditLog": False, "viewSafeMembers": False,
        "accessWithoutConfirmation": True,
        "createFolders": False, "deleteFolders": False, "moveAccountsAndFolders": False,
        "requestsAuthorizationLevel1": False, "requestsAuthorizationLevel2": False
    }

    for svc_user in ["PSMAppUsers", "PSMGWAccounts"]:
        try:
            client.post(f"/Safes/{safe_name}/Members/", {
                "memberName": svc_user, "searchIn": "Vault",
                "memberType": "User", "permissions": svc_perms
            })
            log.info(f"[SIA] ✓ Added '{svc_user}' to safe '{safe_name}'")
        except requests.HTTPError as e:
            if e.response.status_code == 409:
                log.info(f"[SIA] '{svc_user}' already in safe '{safe_name}'")
            else:
                log.warning(f"[SIA] Could not add '{svc_user}': {e}")


# =============================================================================
# STEP 4: RECURRING PASSWORD ROTATION
# =============================================================================

def configure_rotation(client, pvwa_account, rotation_days):
    """Enable CPM automatic management and trigger initial verify."""
    account_id = pvwa_account["id"]

    try:
        client.patch(f"/Accounts/{account_id}", [
            {"op": "replace", "path": "/secretManagement/automaticManagementEnabled", "value": True}
        ])
        log.info(f"[ROTATION] ✓ Automatic management ENABLED for {account_id}")
    except requests.HTTPError:
        log.warning(f"[ROTATION] Could not enable automatic management for {account_id}")

    try:
        client.post(f"/Accounts/{account_id}/Verify", {})
        log.info(f"[ROTATION] ✓ Initial verification triggered for {account_id}")
    except requests.HTTPError:
        log.warning(f"[ROTATION] Verify trigger failed — CPM will retry on next cycle")

    log.info(f"[ROTATION] Rotation every {rotation_days} days (set at platform level)")


# =============================================================================
# REPORT GENERATION
# =============================================================================

def generate_report(results, output_path):
    """Write onboarding results to a CSV report."""
    if not results:
        return

    fieldnames = [
        "timestamp", "db_host", "db_port", "db_name", "db_username",
        "odbc_dsn_name", "safe_name", "platform_id", "account_id",
        "account_name", "odbc_script", "status"
    ]

    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    log.info(f"[REPORT] ✓ Onboarding report saved: {output_path}")


# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="CyberArk PostgreSQL Onboarding — CSV-driven automation"
    )
    parser.add_argument("--csv", required=True, help="Path to CSV file with database targets")
    parser.add_argument("--tenant", default=os.getenv("CYBERARK_TENANT"), help="CyberArk tenant ID")
    parser.add_argument("--client-id", default=os.getenv("CYBERARK_CLIENT_ID"), help="Service user client ID")
    parser.add_argument("--safe", default="DB_PostgreSQL_Prod", help="Safe name (default: DB_PostgreSQL_Prod)")
    parser.add_argument("--platform", default="PostgreSQL", help="Platform ID (default: PostgreSQL)")
    parser.add_argument("--cpm", default="PasswordManager", help="CPM name (default: PasswordManager)")
    parser.add_argument("--odbc-driver", default="PostgreSQL Unicode(x64)", help="ODBC driver name")
    parser.add_argument("--ssl-mode", default="require", help="PostgreSQL SSL mode (default: require)")
    parser.add_argument("--rotation-days", type=int, default=30, help="Password rotation interval in days")
    parser.add_argument("--output-dir", default=".", help="Directory for generated scripts and reports")
    parser.add_argument("--report", default="onboarding_report.csv", help="Output report CSV filename")
    parser.add_argument("--dry-run", action="store_true", help="Generate ODBC scripts only, no API calls")
    args = parser.parse_args()

    # Validate
    if not args.dry_run:
        if not args.tenant:
            log.error("--tenant or CYBERARK_TENANT env required")
            sys.exit(1)
        if not args.client_id:
            log.error("--client-id or CYBERARK_CLIENT_ID env required")
            sys.exit(1)

    client_secret = os.getenv("CYBERARK_CLIENT_SECRET", "")
    if not args.dry_run and not client_secret:
        log.error("CYBERARK_CLIENT_SECRET env required")
        sys.exit(1)

    # Load CSV
    databases = load_databases_from_csv(args.csv)

    print()
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║  CyberArk PostgreSQL Onboarding (CSV-driven)                   ║")
    print("║  Steps: ODBC → PVWA Account → SIA Strong Account → Rotation   ║")
    print(f"║  Databases: {len(databases):<51}║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print()

    # Create output dir
    os.makedirs(args.output_dir, exist_ok=True)

    # Authenticate
    client = None
    if not args.dry_run:
        client = CyberArkClient(args.tenant, args.client_id, client_secret)
        client.authenticate()

    results = []
    success_count = 0
    error_count = 0

    for i, db in enumerate(databases, 1):
        # Allow per-row overrides from CSV
        safe_name = db.get("safe_name") or args.safe
        platform_id = db.get("platform_id") or args.platform

        print(f"\n{'═' * 65}")
        print(f"  [{i}/{len(databases)}] {db['db_host']}:{db['db_port']}/{db['db_name']}")
        print(f"  DSN: {db['odbc_dsn_name']}  |  Safe: {safe_name}  |  Platform: {platform_id}")
        print(f"{'═' * 65}")

        result = {
            "timestamp": datetime.now().isoformat(),
            "db_host": db["db_host"],
            "db_port": db["db_port"],
            "db_name": db["db_name"],
            "db_username": db["db_username"],
            "odbc_dsn_name": db["odbc_dsn_name"],
            "safe_name": safe_name,
            "platform_id": platform_id,
            "account_id": "",
            "account_name": "",
            "odbc_script": "",
            "status": "pending"
        }

        try:
            # Step 1: ODBC Script
            log.info("── Step 1: ODBC DSN ──")
            odbc_path = generate_odbc_script(db, args.odbc_driver, args.ssl_mode, args.output_dir)
            result["odbc_script"] = odbc_path

            if args.dry_run:
                result["status"] = "dry-run"
                results.append(result)
                success_count += 1
                continue

            # Step 2: PVWA Account
            log.info("── Step 2: PVWA Account ──")
            ensure_safe(client, safe_name, args.cpm)
            pvwa_account = create_pvwa_account(client, db, safe_name, platform_id)
            result["account_id"] = pvwa_account.get("id", "")
            result["account_name"] = pvwa_account.get("name", "")

            # Step 3: SIA Strong Account
            log.info("── Step 3: SIA Strong Account ──")
            configure_sia_account(client, db, pvwa_account, safe_name)

            # Step 4: Rotation
            log.info("── Step 4: Password Rotation ──")
            configure_rotation(client, pvwa_account, args.rotation_days)

            result["status"] = "success"
            success_count += 1

        except Exception as e:
            log.error(f"FAILED: {db['db_host']}/{db['db_name']} — {e}")
            result["status"] = f"error: {str(e)[:100]}"
            error_count += 1

        results.append(result)

    # Generate report
    report_path = Path(args.output_dir) / args.report
    generate_report(results, report_path)

    # Summary
    print(f"\n{'═' * 65}")
    print(f"  ONBOARDING COMPLETE")
    print(f"{'═' * 65}")
    print(f"  Total     : {len(databases)}")
    print(f"  Success   : {success_count}")
    print(f"  Errors    : {error_count}")
    print(f"  Report    : {report_path}")
    print(f"  Scripts   : {args.output_dir}/register_odbc_*.ps1")
    print()
    print("  Next Steps:")
    print("  1. Copy .ps1 scripts to CPM/Connector servers and execute")
    print("  2. Verify accounts in PVWA portal")
    print("  3. Set rotation interval on platform: PVWA > Platform Management")
    print("  4. Test SIA database access")
    print()


if __name__ == "__main__":
    main()
