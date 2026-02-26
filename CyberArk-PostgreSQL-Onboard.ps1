<#
.SYNOPSIS
    CyberArk PostgreSQL Database Onboarding (CSV-driven)

.DESCRIPTION
    Reads database targets from CSV and automates:
      1. Register PostgreSQL DSN in Windows ODBC
      2. Create account in PVWA with ODBC DSN
      3. Create strong account in SIA (vaulted access)
      4. Enable recurring password rotation

.PARAMETER CsvFile
    Path to CSV file with database targets (required)

.PARAMETER TenantId
    CyberArk tenant ID (or set CYBERARK_TENANT env)

.PARAMETER ClientId
    Service user client ID (or set CYBERARK_CLIENT_ID env)

.PARAMETER SafeName
    Default safe name (can be overridden per row in CSV)

.PARAMETER PlatformId
    Default platform ID (can be overridden per row in CSV)

.PARAMETER DryRun
    Generate ODBC scripts only, no API calls

.EXAMPLE
    .\CyberArk-PostgreSQL-Onboard.ps1 -CsvFile databases.csv
    .\CyberArk-PostgreSQL-Onboard.ps1 -CsvFile databases.csv -DryRun
    .\CyberArk-PostgreSQL-Onboard.ps1 -CsvFile databases.csv -SafeName "DB_PG_Prod" -RotationDays 60

CSV Format:
    db_host,db_port,db_name,db_username,db_password,odbc_dsn_name,description
    Note: db_password is required for every row.
    Optional columns: safe_name, platform_id (per-row overrides)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CsvFile,

    [string]$TenantId     = $env:CYBERARK_TENANT,
    [string]$ClientId     = $env:CYBERARK_CLIENT_ID,
    [string]$ClientSecret = $env:CYBERARK_CLIENT_SECRET,
    [string]$SafeName     = "DB_PostgreSQL_Prod",
    [string]$PlatformId   = "PostgreSQL",
    [string]$CPMName      = "PasswordManager",
    [string]$ODBCDriver   = "PostgreSQL Unicode(x64)",
    [string]$SSLMode      = "require",
    [int]$RotationDays    = 30,
    [string]$OutputDir    = ".",
    [string]$ReportFile   = "onboarding_report.csv",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# =============================================================================
# CSV LOADERfunction Import-DatabaseCSV {
    param([string]$Path)

    if (-not (Test-Path $Path)) {
        Write-Error "CSV file not found: $Path"
        exit 1
    }

    $data = Import-Csv -Path $Path

    # Validate required columns
    $required = @("db_host", "db_port", "db_name", "db_username", "db_password", "odbc_dsn_name")
    $columns = $data[0].PSObject.Properties.Name
    $missing = $required | Where-Object { $_ -notin $columns }
    if ($missing) {
        Write-Error "CSV missing required columns: $($missing -join ', ')"
        Write-Error "Required: $($required -join ', ')"
        exit 1
    }

    Write-Host "[CSV] Loaded $($data.Count) database(s) from $Path" -ForegroundColor Cyan
    return $data
}

# =============================================================================
# CYBERARK API
# =============================================================================

$script:Token = $null
$script:TokenExpires = 0
$script:ApiBase = ""
$script:IdentityUrl = ""

function Connect-CyberArk {
    param([string]$Tenant, [string]$Id, [string]$Secret)

    $script:IdentityUrl = "https://$Tenant.id.cyberark.cloud"
    $script:ApiBase = "https://$Tenant.privilegecloud.cyberark.cloud/PasswordVault/API"

    Write-Host "[AUTH] Authenticating..." -ForegroundColor Cyan
    $resp = Invoke-RestMethod -Uri "$script:IdentityUrl/oauth2/platformtoken" `
        -Method POST -ContentType "application/x-www-form-urlencoded" `
        -Body @{ grant_type = "client_credentials"; client_id = $Id; client_secret = $Secret }

    $script:Token = $resp.access_token
    $script:TokenExpires = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $resp.expires_in - 60
    Write-Host "[AUTH] ✓ Authenticated" -ForegroundColor Green
}

function Get-AuthHeaders {
    if (-not $script:Token -or [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -ge $script:TokenExpires) {
        Connect-CyberArk -Tenant $TenantId -Id $ClientId -Secret $ClientSecret
    }
    return @{ Authorization = "Bearer $($script:Token)"; "Content-Type" = "application/json" }
}

function Invoke-PVWA {
    param([string]$Method, [string]$Path, [object]$Body, [hashtable]$Query)

    $headers = Get-AuthHeaders
    $uri = "$script:ApiBase$Path"
    if ($Query) {
        $qs = ($Query.GetEnumerator() | ForEach-Object { "$($_.Key)=$([uri]::EscapeDataString($_.Value))" }) -join "&"
        $uri = "$uri?$qs"
    }

    $params = @{ Uri = $uri; Method = $Method; Headers = $headers; ContentType = "application/json" }
    if ($Body) { $params["Body"] = ($Body | ConvertTo-Json -Depth 10) }

    try {
        return Invoke-RestMethod @params
    }
    catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -eq 401) {
            Connect-CyberArk -Tenant $TenantId -Id $ClientId -Secret $ClientSecret
            $params.Headers = Get-AuthHeaders
            return Invoke-RestMethod @params
        }
        throw
    }
}

# =============================================================================
# STEP 1: ODBC DSN
# =============================================================================

function New-ODBCScript {
    param([PSObject]$Db, [string]$Driver, [string]$SSL, [string]$OutDir)

    $dsn = $Db.odbc_dsn_name
    $desc = if ($Db.description) { $Db.description } else { "$($Db.db_name) on $($Db.db_host)" }

    $script = @"
#Requires -RunAsAdministrator
# ODBC DSN: $dsn | Generated: $(Get-Date -Format o)
`$ErrorActionPreference = "Stop"
`$DSN = "$dsn"; `$Driver = "$Driver"; `$Reg = "HKLM:\SOFTWARE\ODBC\ODBC.INI"

# Verify driver
`$dp = "HKLM:\SOFTWARE\ODBC\ODBCINST.INI\`$Driver"
if (-not (Test-Path `$dp)) { Write-Error "Driver '`$Driver' not found"; exit 1 }
`$dll = (Get-ItemProperty `$dp).Driver

# Remove existing
if (Test-Path "`$Reg\`$DSN") {
    Remove-Item "`$Reg\`$DSN" -Recurse -Force
    Remove-ItemProperty "`$Reg\ODBC Data Sources" -Name `$DSN -ErrorAction SilentlyContinue
}

# Create
New-Item "`$Reg\`$DSN" -Force | Out-Null
@{
    Driver = `$dll; Description = "$desc"
    Servername = "$($Db.db_host)"; Port = "$($Db.db_port)"; Database = "$($Db.db_name)"
    Username = "$($Db.db_username)"; SSLMode = "$SSL"
    ReadOnly = "0"; ByteaAsLongVarBinary = "1"; MaxVarcharSize = "255"; BoolsAsChar = "1"
}.GetEnumerator() | ForEach-Object { Set-ItemProperty "`$Reg\`$DSN" -Name `$_.Key -Value `$_.Value }

`$ds = "`$Reg\ODBC Data Sources"
if (-not (Test-Path `$ds)) { New-Item `$ds -Force | Out-Null }
Set-ItemProperty `$ds -Name `$DSN -Value `$Driver

Write-Host "[ODBC] ✓ $dsn → $($Db.db_host):$($Db.db_port)/$($Db.db_name)" -ForegroundColor Green
"@

    $outPath = Join-Path $OutDir "register_odbc_$dsn.ps1"
    Set-Content -Path $outPath -Value $script
    Write-Host "[ODBC] ✓ Script: $outPath" -ForegroundColor Green
    return $outPath
}

# =============================================================================
# STEP 2: PVWA ACCOUNT
# =============================================================================

function New-PVWADatabaseAccount {
    param([PSObject]$Db, [string]$Safe, [string]$Platform)

    # Ensure safe
    try {
        Invoke-PVWA -Method GET -Path "/Safes/$Safe" | Out-Null
    }
    catch {
        if ($_.Exception.Response.StatusCode.value__ -eq 404) {
            Invoke-PVWA -Method POST -Path "/Safes/" -Body @{
                safeName = $Safe; description = "PostgreSQL accounts (auto-provisioned)"
                managingCPM = $CPMName; numberOfDaysRetention = 30
                oLACEnabled = $false; autoPurgeEnabled = $false
            } | Out-Null
            Write-Host "[SAFE] ✓ Created safe: $Safe" -ForegroundColor Green
        } else { throw }
    }

    # Check existing
    $existing = Invoke-PVWA -Method GET -Path "/Accounts" -Query @{
        search = $Db.db_username; filter = "safeName eq $Safe"
    }
    foreach ($a in $existing.value) {
        if ($a.address -eq $Db.db_host -and $a.userName -eq $Db.db_username) {
            Write-Host "[PVWA] Account exists: $($a.id) — skipping" -ForegroundColor Yellow
            return $a
        }
    }

    $password = $Db.db_password
    if (-not $password) {
        Write-Error "db_password is required for $($Db.db_username)@$($Db.db_host)"
        return
    }
    $name = "Database-$Platform-$($Db.db_host)-$($Db.db_username)"

    $acct = Invoke-PVWA -Method POST -Path "/Accounts" -Body @{
        name = $name; address = $Db.db_host; userName = $Db.db_username
        platformId = $Platform; safeName = $Safe
        secretType = "password"; secret = $password
        platformAccountProperties = @{
            DSN = $Db.odbc_dsn_name; Port = [string]$Db.db_port
            Database = $Db.db_name; Notes = "ODBC: $($Db.odbc_dsn_name). Onboarded: $(Get-Date -Format o)"
        }
        secretManagement = @{ automaticManagementEnabled = $true }
    }

    Write-Host "[PVWA] ✓ Created: $($acct.id) | $name | DSN=$($Db.odbc_dsn_name)" -ForegroundColor Green
    return $acct
}

# =============================================================================
# STEP 3: SIA STRONG ACCOUNT
# =============================================================================

function Set-SIAAccount {
    param([object]$Account, [PSObject]$Db, [string]$Safe)

    $id = $Account.id
    try {
        Invoke-PVWA -Method PATCH -Path "/Accounts/$id" -Body @(
            @{ op = "replace"; path = "/platformAccountProperties/DSN";            value = $Db.odbc_dsn_name }
            @{ op = "add";     path = "/platformAccountProperties/SIAEnabled";     value = "True" }
            @{ op = "add";     path = "/platformAccountProperties/ConnectionType"; value = "ODBC" }
        )
        Write-Host "[SIA] ✓ SIA properties set on $id" -ForegroundColor Green
    }
    catch { Write-Host "[SIA] ⚠ Platform property update skipped (may need customization)" -ForegroundColor Yellow }

    $svcPerms = @{
        useAccounts = $true; retrieveAccounts = $true; listAccounts = $true
        addAccounts = $false; updateAccountContent = $false; updateAccountProperties = $false
        initiateCPMAccountManagementOperations = $false; specifyNextAccountContent = $false
        renameAccounts = $false; deleteAccounts = $false; unlockAccounts = $false
        manageSafe = $false; manageSafeMembers = $false; backupSafe = $false
        viewAuditLog = $false; viewSafeMembers = $false; accessWithoutConfirmation = $true
        createFolders = $false; deleteFolders = $false; moveAccountsAndFolders = $false
        requestsAuthorizationLevel1 = $false; requestsAuthorizationLevel2 = $false
    }

    foreach ($svc in @("PSMAppUsers", "PSMGWAccounts")) {
        try {
            Invoke-PVWA -Method POST -Path "/Safes/$Safe/Members/" -Body @{
                memberName = $svc; searchIn = "Vault"; memberType = "User"; permissions = $svcPerms
            }
            Write-Host "[SIA] ✓ Added $svc to $Safe" -ForegroundColor Green
        }
        catch {
            if ($_.Exception.Response.StatusCode.value__ -eq 409) {
                Write-Host "[SIA] $svc already in $Safe" -ForegroundColor DarkGray
            }
        }
    }
}

# =============================================================================
# STEP 4: ROTATION
# =============================================================================

function Enable-Rotation {
    param([object]$Account, [int]$Days)

    $id = $Account.id
    try {
        Invoke-PVWA -Method PATCH -Path "/Accounts/$id" -Body @(
            @{ op = "replace"; path = "/secretManagement/automaticManagementEnabled"; value = $true }
        )
        Write-Host "[ROTATION] ✓ Auto-management enabled for $id" -ForegroundColor Green
    }
    catch { Write-Host "[ROTATION] ⚠ Could not enable auto-management" -ForegroundColor Yellow }

    try {
        Invoke-PVWA -Method POST -Path "/Accounts/$id/Verify" -Body @{}
        Write-Host "[ROTATION] ✓ Initial verify triggered" -ForegroundColor Green
    }
    catch { Write-Host "[ROTATION] ⚠ Verify failed — CPM will retry" -ForegroundColor Yellow }

    Write-Host "[ROTATION] Rotation: every $Days days (set at platform level)" -ForegroundColor Cyan
}

# =============================================================================
# MAIN
# =============================================================================

# Validate
if (-not $DryRun) {
    if (-not $TenantId -or -not $ClientId) {
        Write-Error "TenantId + ClientId required. Set via params or env (CYBERARK_TENANT, CYBERARK_CLIENT_ID)"
        return
    }
    if (-not $ClientSecret) {
        $sec = Read-Host "CyberArk service user password" -AsSecureString
        $ClientSecret = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
    }
}

# Load CSV
$databases = Import-DatabaseCSV -Path $CsvFile

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║  CyberArk PostgreSQL Onboarding (CSV-driven)                   ║" -ForegroundColor Cyan
Write-Host "║  Steps: ODBC → PVWA Account → SIA Strong Account → Rotation   ║" -ForegroundColor Cyan
Write-Host "║  Databases: $($databases.Count.ToString().PadRight(51))║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan

if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }

# Auth
if (-not $DryRun) {
    Connect-CyberArk -Tenant $TenantId -Id $ClientId -Secret $ClientSecret
}

$results = @()
$successCount = 0; $errorCount = 0

for ($i = 0; $i -lt $databases.Count; $i++) {
    $db = $databases[$i]
    $safe = if ($db.safe_name) { $db.safe_name } else { $SafeName }
    $plat = if ($db.platform_id) { $db.platform_id } else { $PlatformId }

    Write-Host "`n$('═' * 65)" -ForegroundColor White
    Write-Host "  [$($i+1)/$($databases.Count)] $($db.db_host):$($db.db_port)/$($db.db_name)" -ForegroundColor White
    Write-Host "  DSN: $($db.odbc_dsn_name)  |  Safe: $safe  |  Platform: $plat"
    Write-Host "$('═' * 65)" -ForegroundColor White

    $row = [ordered]@{
        timestamp     = (Get-Date -Format o)
        db_host       = $db.db_host
        db_port       = $db.db_port
        db_name       = $db.db_name
        db_username   = $db.db_username
        odbc_dsn_name = $db.odbc_dsn_name
        safe_name     = $safe
        platform_id   = $plat
        account_id    = ""
        odbc_script   = ""
        status        = "pending"
    }

    try {
        # Step 1
        $row.odbc_script = New-ODBCScript -Db $db -Driver $ODBCDriver -SSL $SSLMode -OutDir $OutputDir

        if ($DryRun) {
            $row.status = "dry-run"
            $results += [PSCustomObject]$row
            $successCount++
            continue
        }

        # Step 2
        $acct = New-PVWADatabaseAccount -Db $db -Safe $safe -Platform $plat
        $row.account_id = $acct.id

        # Step 3
        Set-SIAAccount -Account $acct -Db $db -Safe $safe

        # Step 4
        Enable-Rotation -Account $acct -Days $RotationDays

        $row.status = "success"
        $successCount++
    }
    catch {
        Write-Host "[ERROR] $($db.db_host)/$($db.db_name): $_" -ForegroundColor Red
        $row.status = "error: $($_.ToString().Substring(0, [Math]::Min(100, $_.ToString().Length)))"
        $errorCount++
    }

    $results += [PSCustomObject]$row
}

# Report
$reportPath = Join-Path $OutputDir $ReportFile
$results | Export-Csv -Path $reportPath -NoTypeInformation
Write-Host "`n[REPORT] ✓ Saved: $reportPath" -ForegroundColor Green

# Summary
Write-Host "`n$('═' * 65)" -ForegroundColor Green
Write-Host "  ONBOARDING COMPLETE" -ForegroundColor Green
Write-Host "$('═' * 65)" -ForegroundColor Green
Write-Host "  Total   : $($databases.Count)"
Write-Host "  Success : $successCount"
Write-Host "  Errors  : $errorCount"
Write-Host "  Report  : $reportPath"
Write-Host ""
Write-Host "  Next Steps:" -ForegroundColor Cyan
Write-Host "  1. Execute register_odbc_*.ps1 on CPM/Connector servers"
Write-Host "  2. Verify accounts in PVWA portal"
Write-Host "  3. Set rotation interval on platform: PVWA > Platform Management"
Write-Host "  4. Test SIA database access"
Write-Host ""
