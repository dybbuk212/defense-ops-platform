#Requires -Version 5.1
<#
.SYNOPSIS
  Smoke test live poste Windows : MeraglimFSO en mode Audit (non destructif),
  conversion du evidence-<ts>.json en bundle dérivé, import par l'API.

.DESCRIPTION
  Le contrat d'import historique (POST /api/audit/import) lit un DOSSIER de
  fichiers sur le système de fichiers de l'API (AUDIT_IMPORT_ROOT) : un poste
  Windows ne peut pas y déposer son evidence directement. Ce script produit
  donc le même bundle dérivé (controls/practices/runs/poam) depuis la preuve
  MeraglimFSO réelle, le sauvegarde localement pour traçabilité, puis le
  POSTe en JSON à POST /api/audit/import-bundle (2.8.0 — même transaction,
  mêmes idempotences que l'import par dossier).

  MeraglimFSO se termine par `exit <code>` : il est lancé en processus séparé
  (pwsh/powershell -File) pour ne pas terminer cet hôte PowerShell. Un code
  de sortie non nul avec une preuve fraîchement générée n'est pas un échec
  du smoke test : en mode Audit, le script rend 1 dès qu'un contrôle FAIL
  existe (constat, pas panne d'outillage).

  Connexion : soit -JwtToken (jeton d'un compte pouvant audit:write AVEC MFA
  — l'import l'exige), soit -Email/-Password (+ -Totp si le compte a enrôlé
  le MFA). Le mot de passe ne doit pas être journalisé par l'ordonnanceur.

.PARAMETER ApiBaseUrl
  Racine API de l'enclave, ex. http://127.0.0.1:4000 (sans slash final).

.PARAMETER JwtToken
  Jeton d'accès déjà émis (compte admin/operator MFA). Prioritaire sur
  Email/Password.

.PARAMETER Email
  Compte de connexion utilisé si -JwtToken est absent.

.PARAMETER Password
  Mot de passe du compte (ne jamais le stocker en clair dans une tâche
  planifiée : préférer -JwtToken émis interactivement).

.PARAMETER Totp
  Code TOTP à 6 chiffres si le compte a le MFA activé (login complet).

.PARAMETER ScriptPath
  Chemin de MeraglimFSO_v4.3-DEFENSE.ps1 (défaut : relatif à ce script).

.PARAMETER OutputDir
  Dossier de sortie MeraglimFSO et du bundle converti
  (défaut : %TEMP%\DefenseComplianceAudit).

.PARAMETER HardeningProfile
  Profil MeraglimFSO (défaut DefenseStandard).

.PARAMETER ComplianceFramework
  Vue de conformité MeraglimFSO (défaut NIST800171 ; lecture seule d'impact).

.PARAMETER EvidencePath
  Preuve existante à convertir (avec -SkipAuditRun pour ne pas relancer
  MeraglimFSO ; sans OutputDir explicite, cherché dans -OutputDir).

.PARAMETER SkipAuditRun
  Ne lance pas MeraglimFSO : convertit/importe la preuve existante.

.PARAMETER SkipImport
  Génère et affiche le bundle + empreintes, sans appeler l'API.

.EXAMPLE
  .\Invoke-LiveAuditSmokeTest.ps1 -ApiBaseUrl http://127.0.0.1:4000 -JwtToken $token

.EXAMPLE
  .\Invoke-LiveAuditSmokeTest.ps1 -ApiBaseUrl http://127.0.0.1:4000 -Email admin@enclave.local -Password $pwd -Totp 123456
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ApiBaseUrl,
    [string]$JwtToken = '',
    [string]$Email = '',
    [string]$Password = '',
    [string]$Totp = '',
    [string]$ScriptPath = '',
    [string]$OutputDir = '',
    [ValidateSet('Minimal', 'Workstation', 'Laptop', 'HighSecurity', 'Server', 'AirGapped', 'Kiosk',
                 'DefenseStandard', 'DefenseHighSecurity', 'DefenseAirGapped', 'DefenseKiosk')]
    [string]$HardeningProfile = 'DefenseStandard',
    [ValidateSet('NIST800171', 'CMMC2', 'CMMC3', 'DoDSTIG', 'CIS', 'All')]
    [string]$ComplianceFramework = 'NIST800171',
    [string]$EvidencePath = '',
    [switch]$SkipAuditRun,
    [switch]$SkipImport
)

$ErrorActionPreference = 'Stop'
$ApiBaseUrl = $ApiBaseUrl.TrimEnd('/')

if (-not $OutputDir) { $OutputDir = Join-Path $env:TEMP 'DefenseComplianceAudit' }
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

if (-not $ScriptPath) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $ScriptPath = Join-Path $repoRoot 'scripts\meraglim\MeraglimFSO_v4.3-DEFENSE.ps1'
}
$ScriptPathResolved = [System.IO.Path]::GetFullPath($ScriptPath)
if (-not $SkipAuditRun -and -not (Test-Path -LiteralPath $ScriptPathResolved)) {
    throw "MeraglimFSO introuvable : $ScriptPathResolved (paramètre -ScriptPath)"
}

function Get-ErrorBody {
    param($Err)
    if ($Err.ErrorDetails -and $Err.ErrorDetails.Message) { return [string]$Err.ErrorDetails.Message }
    try {
        $resp = $Err.Exception.Response
        if ($resp) {
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $body = $reader.ReadToEnd()
            $reader.Dispose()
            if ($body) { return $body }
        }
    } catch { }
    return [string]$Err.Exception.Message
}

function ConvertTo-SafeText {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [System.ValueType]) { return [string]$Value }
    try { return ($Value | ConvertTo-Json -Depth 6 -Compress) } catch { return [string]$Value }
}

function Normalize-Severity {
    param($Value)
    switch (([string]$Value).Trim().ToLowerInvariant()) {
        'high' { return 'High' }
        'medium' { return 'Medium' }
        'low' { return 'Low' }
        default { if ($Value) { return [string]$Value } else { return 'Medium' } }
    }
}

function Get-AccessToken {
    if ($JwtToken) { return $JwtToken }
    if (-not $Email -or -not $Password) {
        throw "Fournir -JwtToken, ou -Email + -Password (jeton lu seul ne suffit pas : l'import exige audit:write avec MFA)."
    }
    $body = [ordered]@{ email = $Email; password = $Password }
    if ($Totp) { $body['totp'] = $Totp }
    $loginJson = $body | ConvertTo-Json -Compress
    try {
        # Octets UTF-8 explicites : sous Windows PowerShell 5.1, un corps
        # string peut partir dans l'encodage par défaut (accents corrompus).
        $resp = Invoke-RestMethod -Uri "$ApiBaseUrl/api/auth/login" -Method Post `
            -ContentType 'application/json; charset=utf-8' -Body ([System.Text.Encoding]::UTF8.GetBytes($loginJson))
    } catch {
        $detail = Get-ErrorBody $_
        if ($detail -match 'MFA_REQUIRED') {
            throw "Login refusé : code TOTP requis pour ce compte (relancer avec -Totp ######, ou -JwtToken émis après MFA)."
        }
        throw "Login refusé par l'API : $detail"
    }
    if (-not $resp.accessToken) { throw "Réponse de login sans accessToken." }
    return [string]$resp.accessToken
}

# ---------------------------------------------------------------------------
# 1. Exécution MeraglimFSO en mode Audit (processus séparé : exit dans le script)
# ---------------------------------------------------------------------------
$evidenceFile = $null
if (-not $SkipAuditRun) {
    $pwshCmd = Get-Command pwsh -ErrorAction SilentlyContinue
    $psCmd = Get-Command powershell -ErrorAction SilentlyContinue
    if ($pwshCmd) { $exe = $pwshCmd.Source }
    elseif ($psCmd) { $exe = $psCmd.Source }
    else { throw "Aucun exécutable PowerShell (pwsh/powershell) pour lancer MeraglimFSO en processus séparé." }

    Write-Host "[*] MeraglimFSO en mode Audit (non destructif) : $ScriptPathResolved"
    $startedAt = Get-Date
    $auditArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPathResolved,
        '-Mode', 'Audit', '-HardeningProfile', $HardeningProfile,
        '-ComplianceFramework', $ComplianceFramework, '-OutputRoot', $OutputDir)
    & $exe @auditArgs
    $auditExitCode = $LASTEXITCODE

    $evidenceFile = Get-ChildItem -LiteralPath $OutputDir -Filter 'evidence-*.json' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $startedAt.AddSeconds(-5) } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $evidenceFile) {
        throw "Aucune preuve evidence-*.json fraîche dans $OutputDir après exécution (code de sortie MeraglimFSO : $auditExitCode)."
    }
    if ($auditExitCode -ne 0) {
        Write-Warning "MeraglimFSO a rendu le code $auditExitCode avec une preuve générée : en mode Audit, un FAIL constaté vaut code 1. La preuve est importée telle quelle."
    }
    Write-Host "[+] Preuve générée : $($evidenceFile.FullName)"
} elseif ($EvidencePath) {
    $evidenceFile = Get-Item -LiteralPath ([System.IO.Path]::GetFullPath($EvidencePath))
} else {
    $evidenceFile = Get-ChildItem -LiteralPath $OutputDir -Filter 'evidence-*.json' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $evidenceFile) { throw "Aucune preuve evidence-*.json dans $OutputDir (fournir -EvidencePath ou retirer -SkipAuditRun)." }
}

# ---------------------------------------------------------------------------
# 2. Conversion evidence MeraglimFSO -> bundle dérivé (même forme que files)
# ---------------------------------------------------------------------------
$rawEvidence = Get-Content -LiteralPath $evidenceFile.FullName -Raw -Encoding UTF8
$evidence = $rawEvidence | ConvertFrom-Json
# ConvertFrom-Json convertit les dates ISO en DateTime (perte du format et du
# fuseau d'origine au cast [string]) : on reprend la valeur brute du fichier.
$generatedAtRaw = if ($rawEvidence -match '"GeneratedAt"\s*:\s*"([^"]+)"') { $Matches[1] } else { [string]$evidence.GeneratedAt }
$records = @($evidence.Records)
if ($records.Count -eq 0) { throw "Preuve sans Records : $($evidenceFile.FullName)" }
if ([string]$evidence.Schema -ne 'MeraglimFSO-Evidence-1') {
    Write-Warning "Schéma de preuve inattendu : '$($evidence.Schema)' (attendu MeraglimFSO-Evidence-1) — conversion tentée quand même."
}

# Dernier enregistrement par contrôle (même règle que le score pondéré du script).
$byId = [ordered]@{}
foreach ($record in $records) {
    $cid = [string]$record.ControlId
    if ($cid) { $byId[$cid] = $record }
}

$finalControls = New-Object System.Collections.Generic.List[object]
$poamItems = New-Object System.Collections.Generic.List[object]
$practiceMap = [ordered]@{}
$runTag = ([string]$evidence.RunId) -replace '[^A-Za-z0-9]', ''
if (-not $runTag) { $runTag = 'run' }
$poamIndex = 0

foreach ($cid in $byId.Keys) {
    $r = $byId[$cid]
    $rawResult = ([string]$r.Result).Trim().ToUpperInvariant()
    $result = if ($rawResult -eq 'FAIL') { 'FAILED' } else { $rawResult }
    if (@('PASS', 'WOULD_CHANGE', 'APPLIED', 'FAILED', 'SKIPPED') -notcontains $result) {
        throw "Résultat inconnu '$($r.Result)' pour le contrôle $cid — import refusé (l'API appliquerait la même règle)."
    }
    $severity = Normalize-Severity $r.Severity
    $detail = ConvertTo-SafeText $r.Detail
    $finalControls.Add([pscustomobject][ordered]@{
        ControlId   = $cid
        Phase       = ConvertTo-SafeText $r.Phase
        Title       = ConvertTo-SafeText $r.Title
        Severity    = $severity
        Result      = $result
        Previous    = ConvertTo-SafeText $r.Previous
        Current     = ConvertTo-SafeText $r.Current
        Detail      = $detail
        Cis         = ConvertTo-SafeText $r.Cis
        Nist        = ConvertTo-SafeText $r.Nist
        Nist800171  = ConvertTo-SafeText $r.Nist800171
        Cmmc        = ConvertTo-SafeText $r.Cmmc
    }) | Out-Null

    if (@('WOULD_CHANGE', 'FAILED') -contains $result) {
        $poamIndex++
        $weakness = ([string]($cid + ' : ' + $detail)).Trim()
        $poamItems.Add([pscustomobject][ordered]@{
            id           = ('POAM-{0}-{1:D4}' -f $runTag, $poamIndex)
            weakness     = $weakness
            controlId    = $cid
            title        = ConvertTo-SafeText $r.Title
            nist800171   = ConvertTo-SafeText $r.Nist800171
            cmmc         = ConvertTo-SafeText $r.Cmmc
            severity     = $severity
            currentState = ConvertTo-SafeText $r.Current
            owner        = 'ISSO'
            status       = 'Open'
            dueDays      = 30
        }) | Out-Null
        if (-not [string]$poamItems[$poamItems.Count - 1].title) {
            $poamItems[$poamItems.Count - 1].title = $cid
        }
    }

    foreach ($pidRaw in (([string]$r.Cmmc) -split ',')) {
        $practiceId = $pidRaw.Trim()
        if ($practiceId -notmatch '^[A-Z]{2,3}\.L2-3\.\d{1,2}\.\d{1,3}$') { continue }
        if (-not $practiceMap.Contains($practiceId)) {
            $requirement = $practiceId -replace '^[A-Z]{2,3}\.L2-', ''
            $reqParts = $requirement -split '\.'
            $practiceMap[$practiceId] = [pscustomobject][ordered]@{
                Requirement  = $requirement
                CmmcPractice = $practiceId
                Family       = ($reqParts[0..1] -join '.')
                Domain       = ($practiceId -split '\.')[0]
                ControlIds   = New-Object System.Collections.Generic.List[string]
                OpenItems    = New-Object System.Collections.Generic.List[string]
            }
        }
        $entry = $practiceMap[$practiceId]
        if (-not $entry.ControlIds.Contains($cid)) { $entry.ControlIds.Add($cid) | Out-Null }
        if (@('WOULD_CHANGE', 'FAILED') -contains $result) {
            $entry.OpenItems.Add("$cid=$result") | Out-Null
        }
    }
}

$practiceRows = New-Object System.Collections.Generic.List[object]
foreach ($practiceId in $practiceMap.Keys) {
    $entry = $practiceMap[$practiceId]
    $practiceRows.Add([pscustomobject][ordered]@{
        Requirement  = $entry.Requirement
        CmmcPractice = $practiceId
        Family       = $entry.Family
        Domain       = $entry.Domain
        Status       = if ($entry.OpenItems.Count -gt 0) { 'Couvert — écart constaté' } else { 'Couvert — conforme' }
        Controls     = ($entry.ControlIds -join ' ; ')
        OpenItems    = ($entry.OpenItems -join ' ; ')
        Note         = ''
    }) | Out-Null
}

$bundle = [ordered]@{
    controls  = [ordered]@{
        runId    = [string]$evidence.RunId
        host     = [string]$evidence.Host
        controls = $finalControls.ToArray()
    }
    practices = [ordered]@{ practices = $practiceRows.ToArray() }
    runs      = [ordered]@{
        runs = @([pscustomobject][ordered]@{
            runId         = [string]$evidence.RunId
            host          = [string]$evidence.Host
            mode          = [string]$evidence.Mode
            profile       = [string]$evidence.Profile
            scriptVersion = [string]$evidence.ScriptVersion
            generatedAt   = $generatedAtRaw
            score         = $evidence.Score
        })
    }
    poam      = [ordered]@{ items = $poamItems.ToArray() }
}

$bundlePath = Join-Path $OutputDir ("audit-import-bundle-" + $runTag + ".json")
$bundleJson = $bundle | ConvertTo-Json -Depth 10
$bundleJson | Set-Content -LiteralPath $bundlePath -Encoding UTF8 -Force

$evidenceHash = (Get-FileHash -LiteralPath $evidenceFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$bundleHash = (Get-FileHash -LiteralPath $bundlePath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "[+] Preuve source : $($evidenceFile.Name) (SHA-256 $evidenceHash)"
Write-Host "[+] Bundle dérivé : $bundlePath (SHA-256 $bundleHash)"
Write-Host "[+] $($finalControls.Count) contrôle(s) final(aux), $($practiceRows.Count) pratique(s) référencée(s), $($poamItems.Count) POA&M généré(s)."

if ($SkipImport) {
    Write-Host "[i] -SkipImport : aucun appel API. Bundle prêt à poster manuellement vers $ApiBaseUrl/api/audit/import-bundle."
    exit 0
}

# ---------------------------------------------------------------------------
# 3. Import JSON direct (l'API reste la source de vérité ; MFA exigé)
# ---------------------------------------------------------------------------
$token = Get-AccessToken
$headers = @{ Authorization = "Bearer $token" }
try {
    $response = Invoke-RestMethod -Uri "$ApiBaseUrl/api/audit/import-bundle" -Method Post `
        -Headers $headers -ContentType 'application/json; charset=utf-8' -Body ([System.Text.Encoding]::UTF8.GetBytes($bundleJson))
} catch {
    $detail = Get-ErrorBody $_
    if ($detail -match 'MFA_REQUIRED') {
        throw "Import refusé : MFA requis (audit:write). Se reconnecter avec enrôlement TOTP actif (le jeton doit porter MFA), puis relancer avec -SkipAuditRun -EvidencePath $($evidenceFile.FullName)."
    }
    throw "Import refusé par l'API : $detail"
}

Write-Host "[✓] Exécution importée dans l'enclave :"
$response | ConvertTo-Json -Depth 6
