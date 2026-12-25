<#
.SYNOPSIS
  Vérification post-déploiement : services, enrôlement Wazuh, Sysmon, artefacts.

.DESCRIPTION
  Ne modifie rien. Retourne un code 0 si le poste est sain, 1 sinon.
  Utilisable en tâche planifiée quotidienne : la sortie peut être envoyée au SIEM.

.PARAMETER ManagerIp
  Si fourni, teste aussi la connectivité TCP vers le manager (port 1514).

.EXAMPLE
  .\health-check.ps1 -ManagerIp 10.0.0.10
#>
[CmdletBinding()]
param(
    [string]$ManagerIp,
    [string]$OutputDirectory = 'C:\ProgramData\DefenseCompliance\out',
    [int]$MaxArtifactAgeHours = 48
)

$ErrorActionPreference = 'Continue'
$issues = New-Object System.Collections.Generic.List[string]
$results = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param([string]$Name, [bool]$Ok, [string]$Detail)
    $script:results.Add([pscustomobject]@{ Controle = $Name; Ok = $Ok; Detail = $Detail })
    if (-not $Ok) { $script:issues.Add("$Name : $Detail") }
}

$sysmon = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
Add-Check 'Service Sysmon64' ([bool]($sysmon -and $sysmon.Status -eq 'Running')) ($(if ($sysmon) { $sysmon.Status } else { 'absent' }))

$wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
Add-Check 'Service WazuhSvc' ([bool]($wazuh -and $wazuh.Status -eq 'Running')) ($(if ($wazuh) { $wazuh.Status } else { 'absent' }))

$agentConf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
Add-Check 'Configuration agent' (Test-Path $agentConf) ($(if (Test-Path $agentConf) { $agentConf } else { 'ossec.conf absent' }))

if (Test-Path $agentConf) {
    $content = Get-Content $agentConf -Raw
    Add-Check 'Manager configuré' ($content -match '<address>') 'balise <address> présente'
    Add-Check 'Journalisation PowerShell' ($content -match 'Microsoft-Windows-PowerShell/Operational') 'canal PowerShell déclaré'
    Add-Check 'Surveillance Sysmon' ($content -match 'Microsoft-Windows-Sysmon/Operational') 'canal Sysmon déclaré'
}

if ($ManagerIp) {
    $tcp = Test-NetConnection -ComputerName $ManagerIp -Port 1514 -WarningAction SilentlyContinue -InformationLevel Quiet
    Add-Check 'Connectivité manager:1514' ([bool]$tcp) ($(if ($tcp) { 'TCP ouvert' } else { 'TCP fermé ou filtré' }))
}

if (Test-Path $OutputDirectory) {
    $latest = Get-ChildItem $OutputDirectory -Filter 'evidence-*.json' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latest) {
        $ageHours = [math]::Round(((Get-Date) - $latest.LastWriteTime).TotalHours, 1)
        Add-Check 'Fraîcheur des preuves' ($ageHours -le $MaxArtifactAgeHours) "$ageHours h (limite $MaxArtifactAgeHours h)"
    } else {
        Add-Check 'Fraîcheur des preuves' $false 'aucun fichier evidence-*.json'
    }
} else {
    Add-Check 'Dossier de sortie' $false "$OutputDirectory absent"
}

$results | Format-Table -AutoSize | Out-String | Write-Host

if ($issues.Count -gt 0) {
    Write-Host "ÉCHEC — $($issues.Count) problème(s) :" -ForegroundColor Red
    $issues | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
Write-Host 'Poste sain : tous les contrôles passent.' -ForegroundColor Green
exit 0
