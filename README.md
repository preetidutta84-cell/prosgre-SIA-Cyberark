# CyberArk PostgreSQL Onboarding Automation

Automates the full onboarding workflow for PostgreSQL databases into CyberArk Privilege Cloud:

1. **ODBC DSN Registration** — Generates PowerShell scripts to register PostgreSQL System DSNs on Windows
2. **PVWA Account Creation** — Creates privileged accounts in CyberArk Vault with ODBC DSN reference
3. **SIA Strong Account** — Configures vaulted access for Secure Infrastructure Access (database brokering)
4. **Password Rotation** — Enables CPM automatic management and triggers initial verification

## Files

| File | Description |
|------|-------------|
| `cyberark_postgres_onboard.py` | Python automation script (CSV-driven) |
| `CyberArk-PostgreSQL-Onboard.ps1` | PowerShell automation script (CSV-driven) |
| `databases_sample.csv` | Sample CSV template — fill in your databases |
| `cyberark_postgres_config_sample.json` | Optional JSON config for tenant/safe/platform settings |

## CSV Format

```csv
db_host,db_port,db_name,db_username,db_password,odbc_dsn_name,description
postgres-prod-01.example.com,5432,app_production,cyberark_svc,YourPassword,PostgreSQL_Prod_AppDB,Production App DB
```

**Required columns:** `db_host`, `db_port`, `db_name`, `db_username`, `db_password`, `odbc_dsn_name`  
**Optional columns:** `description`, `safe_name`, `platform_id` (per-row overrides)

## Quick Start

### Python
```bash
export CYBERARK_TENANT="mytenant"
export CYBERARK_CLIENT_ID="svc@cyberark.cloud.mytenant"
export CYBERARK_CLIENT_SECRET="password"

pip install requests
python3 cyberark_postgres_onboard.py --csv databases.csv
```

### PowerShell
```powershell
$env:CYBERARK_TENANT = "mytenant"
$env:CYBERARK_CLIENT_ID = "svc@cyberark.cloud.mytenant"
$env:CYBERARK_CLIENT_SECRET = "password"

.\CyberArk-PostgreSQL-Onboard.ps1 -CsvFile databases.csv
```

### Dry Run (generate ODBC scripts only, no API calls)
```bash
python3 cyberark_postgres_onboard.py --csv databases.csv --dry-run
```

## Output

- `register_odbc_<DSN>.ps1` — One ODBC registration script per database (execute on CPM/Connector server)
- `onboarding_report.csv` — Results with account IDs, status, and timestamps

## Prerequisites

- CyberArk Privilege Cloud tenant with API access
- Service user with **Privilege Cloud Safe Managers** role
- PostgreSQL ODBC driver installed on target CPM/Connector servers
- `PostgreSQL` platform configured in PVWA (platform ID is case-sensitive)

## Post-Onboarding

1. Execute `register_odbc_*.ps1` scripts on CPM/Connector servers
2. Verify accounts in PVWA portal
3. Set rotation interval on platform: **PVWA → Administration → Platform Management → PostgreSQL**
4. Test SIA database access via CyberArk portal/CLI
