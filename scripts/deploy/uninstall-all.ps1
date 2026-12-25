<#
.SYNOPSIS
  Désinstallation propre : arrêt de Sysmon, retrait de l'agent Wazuh, archivage
  des journaux avant suppression.

.DESCRIPTION
  L'ordre inverse du déploiement garantit qu'aucune télémétrie n'est perdue
  avant archivage. Les journaux Sysmon sont exportés en .evtx dans
  C:\ProgramData\DefenseCompliance\archive AVANT désinstallation
  (AU.L2-3.3.8 : conservation des journaux).

.PARAMETER KeepLogs
  Ne supprime pas le dossier d'archive (défaut : conserve).

.EXAMPLE
  .\uninstall-all.ps1 -Confirm:$false

.NOTES
  Non exécuté sur un poste réel dans le cadre de ce dépôt.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$ArchiveDirectory = 'C:\ProgramData\DefenseCompliance\archive',
    [switch]$RemoveArchive
)

$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } default { 'Cyan' } }
    Write-Host ("[{0}] {1}" -f $Level, $Message) -ForegroundColor $color
}

function Export-EventLogs {
    param([string]$Destination)
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    foreach ($log in @('Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational')) {
        $safe = ($log -replace '[\\/]', '-')
        $target = Join-Path $Destination "$safe-$stamp.evtx"
        try {
            wevtutil epl $log $target
            Write-Step "Journal exporté : $target" 'OK'
        } catch {
            Write-Step "Export impossible pour $log : $($_.Exception.Message)" 'WARN'
        }
    }
    $out = 'C:\ProgramData\DefenseCompliance\out'
    if (Test-Path $out) {
        $dest = Join-Path $Destination "compliance-$stamp"
        Copy-Item $out $dest -Recurse -Force
        Write-Step "Artefacts de conformité archivés dans $dest" 'OK'
    }
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Droits administrateur requis'
}

if ($PSCmdlet.ShouldProcess('poste local', 'désinstallation Sysmon + Wazuh')) {
    Export-EventLogs -Destination $ArchiveDirectory

    $sysmon = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    if ($sysmon) {
        $exe = Join-Path $PSScriptRoot '..\sysmon\sysmon64.exe'
        if (Test-Path $exe) { & $exe -u } else { Stop-Service 'Sysmon64' -Force }
        Write-Step 'Sysmon désinstallé' 'OK'
    }

    $wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
    if ($wazuh) {
        Stop-Service -Name 'WazuhSvc' -Force -ErrorAction SilentlyContinue
        $uninstaller = Get-ChildItem 'C:\Program Files (x86)\ossec-agent\uninstall*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($uninstaller) {
            Start-Process $uninstaller.FullName -ArgumentList '/S' -Wait
        } else {
            $msi = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue |
                Get-ItemProperty | Where-Object { $_.DisplayName -like 'Wazuh Agent*' } | Select-Object -First 1
            if ($msi) { Start-Process msiexec.exe -ArgumentList "/x $($msi.PSChildName) /qn" -Wait }
        }
        Write-Step 'Agent Wazuh désinstallé' 'OK'
    }

    if ($RemoveArchive) {
        if ($PSCmdlet.ShouldProcess($ArchiveDirectory, 'suppression de l''archive de journaux')) {
            Remove-Item $ArchiveDirectory -Recurse -Force
            Write-Step 'Archive supprimée (action irréversible)' 'WARN'
        }
    } else {
        Write-Step "Archive conservée : $ArchiveDirectory" 'OK'
    }
}
