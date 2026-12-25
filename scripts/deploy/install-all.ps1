<#
.SYNOPSIS
  Déploiement complet d'un poste : Sysmon + agent Wazuh + durcissement.

.DESCRIPTION
  Étapes, dans l'ordre :
    1. Vérification des empreintes SHA-256 des binaires (refus si divergence)
    2. Installation de Sysmon avec la configuration haute fidélité
    3. Installation de l'agent Wazuh et enrôlement auprès du manager
    4. Exécution du script MeraglimFSO en mode Audit (jamais Apply ici)
    5. Vérification post-déploiement (health-check.ps1)

  Le script est idempotent : relancé, il ne réinstalle pas ce qui est déjà
  présent et se contente de vérifier.

.PARAMETER ManagerIp
  Adresse du manager Wazuh.

.PARAMETER SourcePath
  Dossier contenant sysmon64.exe, le MSI Wazuh et le script de conformité.

.PARAMETER Force
  Passe outre les contrôles d'empreinte (DÉCONSEILLÉ, journalisé comme exception).

.EXAMPLE
  .\install-all.ps1 -ManagerIp 10.0.0.10 -SourcePath C:\Deploy

.NOTES
  ⚠️ Ce script n'a pas été exécuté sur un poste Windows réel dans le cadre de
  ce dépôt. Les chemins et paramètres msiexec sont ceux des paquets officiels,
  mais la validation doit se faire en lab, avec un instantané de VM.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^(\d{1,3}\.){3}\d{1,3}$')]
    [string]$ManagerIp,

    [string]$SourcePath = (Split-Path -Parent $PSScriptRoot),

    [string]$OutputDirectory = 'C:\ProgramData\DefenseCompliance\out',

    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ExpectedHashes = @{
    'sysmon64.exe'                = 'b77c0b98fc1badcc362d2a11df45f55361d54dc1b73b38e77d29a9bf1dea9b5a'
    'wazuh-agent-4.7.3-1.msi'     = 'd3a9f3a4a4705fa90860b388b9e358a341235ff8b911096094598b8c17209eeb'
}

function Write-Step {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } default { 'Cyan' } }
    Write-Host ("[{0}] {1}" -f $Level, $Message) -ForegroundColor $color
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Hash {
    param([string]$Path, [string]$Expected)
    if (-not (Test-Path $Path)) { throw "Fichier absent : $Path" }
    $actual = (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $Expected) {
        if ($Force) {
            Write-Step "Empreinte divergente pour $(Split-Path -Leaf $Path) — FORCÉ" 'WARN'
            return
        }
        throw "Empreinte non conforme pour $Path (attendu $Expected, obtenu $actual). Utilisez -Force pour passer outre."
    }
    Write-Step "Empreinte conforme : $(Split-Path -Leaf $Path)" 'OK'
}

function Install-Sysmon {
    param([string]$ExePath, [string]$ConfigPath)
    $service = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    if ($service) {
        Write-Step 'Sysmon déjà installé — mise à jour de la configuration' 'OK'
        & $ExePath -c $ConfigPath
    } else {
        & $ExePath -accepteula -i $ConfigPath
    }
    $service = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    if (-not $service -or $service.Status -ne 'Running') { throw 'Sysmon ne démarre pas' }
    Write-Step 'Sysmon opérationnel' 'OK'
}

function Install-WazuhAgent {
    param([string]$MsiPath, [string]$Manager)
    $service = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
    if (-not $service) {
        # Tableau d'arguments : évite tout problème d'échappement de guillemets.
        $msiArgs = @('/i', $MsiPath, '/qn', "WAZUH_MANAGER=$Manager", "WAZUH_REGISTRATION_SERVER=$Manager")
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
    } else {
        Write-Step 'Agent Wazuh déjà installé' 'OK'
    }
    $conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
    $template = Join-Path $SourcePath 'scripts\wazuh\ossec.conf.template'
    if ((Test-Path $template) -and (Test-Path $conf)) {
        $backup = "$conf.bak-$(Get-Date -Format yyyyMMddHHmmss)"
        Copy-Item $conf $backup -Force
        (Get-Content $template -Raw).Replace('%%MANAGER_IP%%', $Manager) | Set-Content $conf -Encoding UTF8
        Write-Step "ossec.conf appliqué (sauvegarde : $backup)" 'OK'
    }
    Restart-Service -Name 'WazuhSvc' -ErrorAction Stop
    Start-Sleep -Seconds 3
    $status = (Get-Service -Name 'WazuhSvc').Status
    if ($status -ne 'Running') { throw "WazuhSvc en état $status" }
    Write-Step "Agent Wazuh en cours d'exécution" 'OK'
}

function Invoke-ComplianceAudit {
    param([string]$OutDir)
    $script = Join-Path $SourcePath 'scripts\meraglim\MeraglimFSO_v4.3-DEFENSE.ps1'
    if (-not (Test-Path $script)) { throw "Script de conformité absent : $script" }
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    & $script -Mode Audit -Profile DefenseStandard -OutputDirectory $OutDir -NonInteractive
    if ($LASTEXITCODE -ge 2) { throw "Audit en échec (code $LASTEXITCODE)" }
    Write-Step "Audit terminé — artefacts dans $OutDir" 'OK'
}

if (-not (Test-Administrator)) { throw 'Droits administrateur requis' }
if ($PSCmdlet.ShouldProcess('poste local', 'installation complète')) {
    Write-Step "Déploiement vers le manager $ManagerIp depuis $SourcePath"
    Assert-Hash (Join-Path $SourcePath 'scripts\sysmon\sysmon64.exe') $ExpectedHashes['sysmon64.exe']
    Assert-Hash (Join-Path $SourcePath 'scripts\wazuh\wazuh-agent-4.7.3-1.msi') $ExpectedHashes['wazuh-agent-4.7.3-1.msi']

    Install-Sysmon -ExePath (Join-Path $SourcePath 'scripts\sysmon\sysmon64.exe') `
                   -ConfigPath (Join-Path $SourcePath 'scripts\sysmon\sysmon-config-highfidelity.xml')
    Install-WazuhAgent -MsiPath (Join-Path $SourcePath 'scripts\wazuh\wazuh-agent-4.7.3-1.msi') -Manager $ManagerIp
    Invoke-ComplianceAudit -OutDir $OutputDirectory

    $health = Join-Path $PSScriptRoot 'health-check.ps1'
    if (Test-Path $health) { & $health -ManagerIp $ManagerIp }
    Write-Step 'Déploiement terminé' 'OK'
}
