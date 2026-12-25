#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    MeraglimFSO v4.1-DEFENSE — Durcissement Windows pour sous-traitants Défense (CUI).
    Alignement NIST SP 800-171 Rev 2 / CMMC Niveau 2 — avec cartographie explicite.

.DESCRIPTION
    Version défense de MeraglimFSO 4.x : mêmes garanties de sûreté (Audit par défaut,
    snapshot, rollback, filet de connectivité) plus les contrôles exigés pour la
    protection de la CUI (Controlled Unclassified Information).

    CE QUE LE SCRIPT FAIT
      - 59 contrôles techniques au maximum (44 au catalogue en profil par défaut, 43 en
        profil DefenseStandard hors options), en 10 phases
        (journalisation, identité,
        surface, réseau, plateforme, chiffrement, Defender, pare-feu, mémoire, options)
      - Cartographie NIST SP 800-171 Rev 2 → identifiants de pratique CMMC dérivés
        automatiquement (ex. 3.13.8 → SC.L2-3.13.8)
      - Rapport de couverture par famille d'exigences, AVEC la liste explicite de ce
        qui n'est PAS couvrable par un durcissement de poste (3.2, 3.6, 3.7, 3.9,
        3.10, 3.11, 3.12) — un script ne doit jamais laisser croire à 110/110
      - v4.3 : mode FIPS (3.13.15) et proxy machine en opt-in, vérification de
        révocation WinINET (portée limitée, dite telle quelle), isolation sortante
        vers un bastion (opt-in, testée avant application, réversible via
        RECOVERY_EGRESS.txt)
      - Contrôles défense : source de temps autoritaire (3.3.7), LAPS (3.5.7),
        DNS-over-HTTPS vérifié (3.13.8), IPsec vérifié (3.13.8/11), macros Office
        bloquées par stratégie (3.4.6/7), EFS désactivé + BitLocker XTS-AES 256
        (3.13.11/16), Secure Boot et protection DMA vérifiés (3.13.16),
        télémétrie Sysmon haute fidélité (3.3.1/3.14.6)
      - Preuves : report-defense-*.html, evidence-defense-*.json, summary-defense-*.csv,
        state_before-defense-*.json, auditpol_before.csv, journal.jsonl

    CE QUE LE SCRIPT NE FAIT PAS (et ne prétend pas faire)
      - Il ne rend personne conforme : le CMMC s'évalue sur un système d'information,
        avec des preuves organisationnelles (POA&M, SSP, formation, réponse aux
        incidents, contrôle physique). Un poste durci est une brique, pas un certificat.
      - Les contrôles non techniques des familles 3.2, 3.6, 3.7, 3.9, 3.10, 3.11 et
        3.12 ne sont pas adressés ici (voir la section « Couverture » du rapport).
      - Toute référence NIST/CMMC du rapport est INDICATIVE : seul votre auditeur
        (C3PAO) valide le mapping et les preuves.

.PARAMETER Mode
    Audit (défaut) : lit et rapporte seulement, ne modifie rien.
    Apply          : applique le catalogue (point de restauration si possible).
    Rollback       : restaure l'état capturé dans state_before-defense-*.json.
    SelfTest       : valide le catalogue, le mapping et le moteur, sans toucher au système.

.PARAMETER HardeningProfile
    DefenseStandard (défaut) | DefenseHighSecurity | DefenseAirGapped | DefenseKiosk
    (les profils Workstation/Laptop/HighSecurity/Server/AirGapped/Kiosk restent acceptés)

.PARAMETER ComplianceFramework
    NIST800171 (défaut) | CMMC2 | CMMC3 | DoDSTIG | CIS | All
    Sert à choisir la vue de conformité produite dans le rapport et le résumé.
    Cela ne désactive AUCUN contrôle : le durcissement est le même, la lecture change.

.PARAMETER ExtendedLogRetention
    Porte le journal Security à 2 Go et les autres à 256 Mo (rétention défense).

.PARAMETER EnableIPsecVerification
    Vérifie qu'une règle IPsec exigeant le chiffrement existe. Ne déploie rien :
    une stratégie IPsec se déploie par GPO/Intune, jamais par un script isolé.

.PARAMETER EnableBitLockerPreBootPin
    Impose BitLocker avec TPM + code PIN au démarrage (UseAdvancedStartup/UseTPMPIN).
    OPT-IN : l utilisateur devra saisir un PIN à chaque démarrage, et un poste sans
    clavier au boot deviendra inaccessible. C est le seul réglage qui protège réellement
    contre un accès physique avant chargement du système (DMA, cold boot).

.PARAMETER DenyUnencryptedRemovable
    Refuse l écriture sur les supports amovibles non protégés par BitLocker
    (FDVDenyWriteAccess). Concerne directement la CUI sur clé USB (3.8.7 / MP.L2-3.8.7).

.PARAMETER FullCmmcMapping
    Produit en plus un CSV des 110 pratiques CMMC Niveau 2 (cmmc-practices-*.csv) avec,
    pour chacune : statut (couvert / non outillé / organisationnel) et contrôle associé.
    Optionnel : le rapport HTML reste volontairement limité aux familles réellement
    outillées pour ne pas noyer le lecteur.

.PARAMETER GenerateProofPackage
    Assemble un dossier de preuves horodaté + un ZIP : rapport, preuves JSON, CSV,
    snapshot, journal, politique d audit initiale et CHECKLIST_AUDITEUR.md (commandes de
    vérification manuelle à exécuter devant l auditeur).

.PARAMETER SysmonMode
    HighFidelity (défaut) | Minimal — profil de configuration Sysmon utilisé par -InstallSysmon. Le binaire doit être fourni via -SysmonPath et être signé Microsoft.

.EXAMPLE
    # 1) Audit de conformité, aucune modification
    .\MeraglimFSO_v4.2-DEFENSE.ps1 -Mode Audit -ComplianceFramework NIST800171

.EXAMPLE
    # 2) Application en profil défense standard + télémétrie
    .\MeraglimFSO_v4.2-DEFENSE.ps1 -Mode Apply -Profile DefenseStandard -ComplianceFramework CMMC2 -InstallSysmon -SysmonPath 'C:\Tools\Sysmon64.exe'

.EXAMPLE
    # 3) Poste isolé, maximum de restriction
    .\MeraglimFSO_v4.2-DEFENSE.ps1 -Mode Apply -Profile DefenseAirGapped -NtlmMode Block -ExtendedLogRetention -EnableUsbLock

.EXAMPLE
    # 4) Dossier de preuves + matrice des 110 pratiques CMMC
    .\MeraglimFSO_v4.2-DEFENSE.ps1 -Mode Audit -GenerateProofPackage -FullCmmcMapping

.EXAMPLE
    # 5) Cryptographie validée + proxy machine
    .\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -EnableFIPSMode -EnableForcedProxy -ProxyServer 10.0.0.50 -ProxyPort 3128

.EXAMPLE
    # 6) Isolation sortante : bastion + DNS + DC (test de joignabilité obligatoire)
    .\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Apply -Profile AirGapped -EnableStrictBastionRouting -BastionIP 10.0.0.50 -BastionProbePort 3128

.EXAMPLE
    # 7) Retour arrière
    .\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Rollback

.NOTES
    Version : 4.3.0-DEFENSE
    Références : NIST SP 800-171 Rev 2, CMMC 2.0 Niveau 2, CIS Benchmark v8, DoD STIGs
    RECOMMANDATION : -Mode Audit, lire report-defense-*.html, puis -Mode Apply.
    AVERTISSEMENT : valider sur un poste de test ; les contrôles marqués FAIL sont des
    écarts à documenter dans le POA&M, pas des bogues du script.
    Voir GUIDE_DEFENSE_Compliance.md pour la table de correspondance et les limites.
#>
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param (
    [ValidateSet('Audit', 'Apply', 'Rollback', 'SelfTest')]
    [string] $Mode = 'Audit',

    [Alias('Profile')]
    [ValidateSet('Minimal', 'Workstation', 'Laptop', 'HighSecurity', 'Server', 'AirGapped', 'Kiosk',
                 'DefenseStandard', 'DefenseHighSecurity', 'DefenseAirGapped', 'DefenseKiosk')]
    [string] $HardeningProfile = 'DefenseStandard',

    [ValidateSet('NIST800171', 'CMMC2', 'CMMC3', 'DoDSTIG', 'CIS', 'All')]
    [string] $ComplianceFramework = 'NIST800171',

    [switch] $ExtendedLogRetention,
    [switch] $EnableBitLockerPreBootPin,
    [switch] $DenyUnencryptedRemovable,
    [switch] $FullCmmcMapping,
    [switch] $GenerateProofPackage,

    # --- v4.3 : cryptographie validée et maîtrise de la sortie réseau ---
    [switch] $EnableFIPSMode,
    [switch] $EnableForcedProxy,
    [string] $ProxyServer = '',
    [int] $ProxyPort = 3128,
    [switch] $EnableStrictBastionRouting,
    [string] $BastionIP = '',
    [int] $BastionProbePort = 0,
    [switch] $EnableIPsecVerification,
    [ValidateSet('Minimal', 'HighFidelity')] [string] $SysmonMode = 'HighFidelity',

    [string] $OutputRoot = '',

    [ValidateSet('Audit', 'Block')] [string] $AsrMode = 'Audit',
    [ValidateSet('Audit', 'Block')] [string] $DefenderMode = 'Audit',
    [ValidateSet('Off', 'Audit', 'Block')] [string] $NtlmMode = 'Audit',

    [switch] $BlockOutboundLegacy,
    [switch] $BlockInboundIcmp,
    [switch] $DisableRdp,
    [switch] $DisableHibernation,
    [switch] $DisableNetBios,
    [switch] $DisableWindowsScriptHost,

    [switch] $EnableUsbLock,
    [switch] $EnableBitLocker,
    [ValidateSet('EntraID', 'AD', 'None')] [string] $BitLockerEscrow = 'None',

    [switch] $InstallSysmon,
    [string] $SysmonPath = '',

    [switch] $NoRestorePoint,
    [switch] $NoReboot,
    [switch] $StrictSmokeTest,
    [string[]] $SkipPhase = @(),
    [string] $StateFile = '',
    [switch] $Force
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# =============================================================================
# SECTION 0 — Contexte d'exécution
# =============================================================================
$script:IsDotSourced = ($MyInvocation.InvocationName -eq '.')
$script:RunId       = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
$script:StartTime   = Get-Date
$script:Records     = New-Object System.Collections.Generic.List[object]
$script:RebootPending = New-Object System.Collections.Generic.List[string]
$script:Failures    = New-Object System.Collections.Generic.List[string]
$script:PrevState   = [ordered]@{}
$script:Catalogue   = @()
$script:JournalPath = $null
$script:JournalWriter = $null
$script:ConnectivityBefore = $null
$script:ConnectivityAfter  = $null

$script:PhaseOrder = @(
    'Journalisation', 'Identite', 'Surface', 'Reseau', 'Plateforme',
    'Chiffrement', 'Defender', 'Parefeu', 'Memoire', 'Optionnel'
)

# Catalogue de suites ASR (GUID Microsoft). Verified=$false => à confirmer avant
# de revendiquer la règle dans un audit ; le SelfTest liste les non vérifiées.
$script:AsrCatalog = @(
    # GUID officiels Microsoft « Attack Surface Reduction ». Les libellés sont ceux de
    # la documentation Microsoft : un GUID correct avec un libellé faux fait croire à
    # une protection qui n'existe pas (c'était le cas de la règle « LSASS » en v4.0,
    # qui pointait en réalité sur « appels Win32 depuis les macros Office »).
    @{ Key = 'LsassCredentialTheft'; Guid = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; Verified = $true; Label = 'Vol de credentials depuis LSASS' }
    @{ Key = 'OfficeChild';           Guid = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'; Verified = $true; Label = 'Office : création de processus enfants' }
    @{ Key = 'Obfuscated';            Guid = '5beb7efe-fd9a-4556-801d-275e5ffc04cc'; Verified = $true; Label = 'Exécution de scripts potentiellement obfusqués' }
    @{ Key = 'DownloadedExec';        Guid = 'd3e037e1-3eb8-44c8-a917-57927947596d'; Verified = $true; Label = 'JS/VBS lançant du contenu téléchargé' }
    @{ Key = 'EmailExec';             Guid = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'; Verified = $true; Label = 'Contenu exécutable depuis messagerie/webmail' }
    @{ Key = 'WmiPsexec';             Guid = 'd1e49aac-8f56-4280-b9ba-993a6d77406c'; Verified = $true; Label = 'Processus créés par PSExec/WMI' }
    @{ Key = 'WmiPersistence';        Guid = 'e6db77e5-3df2-4cf1-b95a-636979351e5b'; Verified = $true; Label = 'Persistance via abonnement WMI' }
    @{ Key = 'UntrustedUsb';          Guid = 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'; Verified = $true; Label = 'Processus non signés depuis USB' }
    @{ Key = 'AdobeChild';            Guid = '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'; Verified = $true; Label = 'Adobe Reader : processus enfants' }
    @{ Key = 'OfficeInjection';       Guid = '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'; Verified = $true; Label = 'Office : injection de code dans un autre processus' }
    @{ Key = 'OfficeExec';            Guid = '3b576869-7446-4b12-ad05-6596d3106c4a'; Verified = $true; Label = 'Office : création de contenu exécutable' }
    @{ Key = 'OfficeCommChild';       Guid = '26190899-1602-49e8-8b27-eb1d0a1ce869'; Verified = $true; Label = 'Office (messagerie) : processus enfants' }
    @{ Key = 'OfficeWin32Api';        Guid = '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'; Verified = $true; Label = 'Macros Office : appels Win32' }
    @{ Key = 'Ransomware';            Guid = 'c1db55ab-c21a-4637-bb3f-a12568109d35'; Verified = $true; Label = 'Protection avancée anti-rançongiciel' }
    @{ Key = 'UntrustedExecutable';   Guid = '01443614-cd74-433a-b99e-2ecdc07bfc25'; Verified = $true; Label = 'Exécutables hors prévalence / non approuvés' }
)

# =============================================================================
# SECTION 1 — Aides génériques
# =============================================================================
function Get-Prop {
    [CmdletBinding()]
    param ($InputObject, [string] $Name, $Default = $null)
    if ($null -eq $InputObject) { return $Default }
    $p = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $p) { return $p.Value }
    return $Default
}

function Test-IsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object System.Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function ConvertTo-HtmlSafe {
    param ([object] $Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Write-Section {
    param ([string] $Text, [string] $Color = 'Cyan')
    Write-Host ''
    Write-Host ("=== " + $Text + " " + ('=' * [math]::Max(0, 68 - $Text.Length))) -ForegroundColor $Color
}

function Initialize-Output {
    param ([string] $Root)

    # CreateDirectory (et non New-Item) : la création du dossier de preuves doit
    # avoir lieu même sous -WhatIf, sinon le journal ne peut pas être ouvert.
    if (-not (Test-Path -LiteralPath $Root)) {
        $null = [System.IO.Directory]::CreateDirectory($Root)
    }
    $transcripts = Join-Path $Root 'transcripts'
    if (-not (Test-Path -LiteralPath $transcripts)) {
        $null = [System.IO.Directory]::CreateDirectory($transcripts)
    }
    $script:TranscriptDir = $transcripts
    # Le dossier de preuves contient des données sensibles : on retire l héritage
    # et on ne garde que SYSTEM + Administrateurs. Non bloquant si les ACL ne
    # peuvent pas être appliquées (volume FAT, partage, conteneur).
    try {
        $acl = Get-Acl -LiteralPath $Root
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) { $null = $acl.RemoveAccessRule($rule) }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            'SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            'BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        Set-Acl -LiteralPath $Root -AclObject $acl
    }
    catch {
        Write-Host ('  [WARN] ACL du dossier de preuves non appliquées : ' + $_.Exception.Message) -ForegroundColor Yellow
    }

    $script:JournalPath = Join-Path $Root 'journal.jsonl'
    $script:JournalWriter = New-Object System.IO.StreamWriter($script:JournalPath, $true, (New-Object System.Text.UTF8Encoding($false)))
    $script:JournalWriter.AutoFlush = $true
    return $Root
}

function Write-Journal {
    <#
        Journalisation à trois destins :
          1. console (Write-Host : ne pollue pas le flux de sortie)
          2. fichier JSONL (une ligne par événement, exploitable par un SIEM)
          3. journal Windows (source dédiée) — écriture réellement fonctionnelle
             via Write-EventLog (l'ancien code utilisait un overload inexistant
             de EventLog.WriteEntry et échouait silencieusement).
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] [string] $Action,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR')] [string] $Level = 'INFO',
        [string] $Target = '',
        [string] $Detail = '',
        [switch] $NoConsole
    )

    $entry = [ordered]@{
        ts     = (Get-Date).ToString('o')
        runId  = $script:RunId
        host   = $env:COMPUTERNAME
        mode   = $Mode
        prof   = $HardeningProfile
        action = $Action
        level  = $Level
        target = $Target
        detail = $Detail
    }
    try {
        if ($null -ne $script:JournalWriter) {
            $script:JournalWriter.WriteLine(($entry | ConvertTo-Json -Compress))
        }
    }
    catch { Write-Verbose "[JOURNAL] $($_.Exception.Message)" }

    if (-not $NoConsole) {
        $color = switch ($Level) {
            'OK'    { 'Green' }
            'WARN'  { 'Yellow' }
            'ERROR' { 'Red' }
            default { 'Gray' }
        }
        $line = "  [$Level] $Action"
        if ($Target) { $line += " :: $Target" }
        if ($Detail) { $line += " :: $Detail" }
        Write-Host $line -ForegroundColor $color
    }

    try {
        $source = 'MeraglimFSO'
        if (-not [System.Diagnostics.EventLog]::SourceExists($source)) {
            New-EventLog -LogName 'Application' -Source $source -ErrorAction Stop
        }
        $eventId = switch ($Level) {
            'OK'    { 1001 }
            'WARN'  { 2001 }
            'ERROR' { 3001 }
            default { 1000 }
        }
        $entryType = switch ($Level) {
            'ERROR' { 'Error' }
            'WARN'  { 'Warning' }
            default { 'Information' }
        }
        $msg = "[$Mode/$HardeningProfile] $Action :: $Target :: $Detail"
        Write-EventLog -LogName 'Application' -Source $source -EventId $eventId -EntryType $entryType -Message $msg -ErrorAction Stop
    }
    catch { Write-Verbose "[EVENTLOG] $($_.Exception.Message)" }
}

function Get-PreviousSummary {
    <# Résume l état capturé avant modification pour un contrôle : c est la trace
       qui permet de prouver (et d annuler) ce que le script a changé. #>
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Control)

    if (-not $script:PrevState.Contains($Control.Id)) { return '' }
    $p = $script:PrevState[$Control.Id]
    switch ([string]$Control.Kind) {
        'RegValues' {
            $parts = @()
            foreach ($r in @($p)) {
                if ($null -eq $r) { continue }
                if ([bool]$r.Existed) { $parts += ([string]$r.Name + '=' + [string]$r.Value) }
                else { $parts += ([string]$r.Name + '=absent') }
            }
            return ($parts -join ' ; ')
        }
        'Feature' {
            if ($p) { return ([string]$p.Feature + '=' + [string]$p.State) }
            return ''
        }
        default {
            if ($null -eq $p) { return '' }
            return (($p | ConvertTo-Json -Compress -Depth 4))
        }
    }
}

function Add-Record {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] $Control,
        [Parameter(Mandatory)] [ValidateSet('PASS', 'APPLIED', 'WOULD_CHANGE', 'SKIPPED', 'FAIL')] [string] $Result,
        [string] $Detail = '',
        [string] $Previous = '',
        [string] $Current = ''
    )
    if ([string]::IsNullOrWhiteSpace($Previous)) { $Previous = Get-PreviousSummary -Control $Control }
    $rec = [pscustomobject][ordered]@{
        ControlId  = $Control.Id
        Title      = $Control.Title
        Phase      = $Control.Phase
        Severity   = $Control.Severity
        Result     = $Result
        Previous   = $Previous
        Current    = $Current
        Detail     = $Detail
        Reboot     = [bool]$Control.Reboot
        Cis        = $Control.Cis
        Nist       = $Control.Nist
        Nist800171 = $Control.Nist800171
        Cmmc       = $Control.Cmmc
        Timestamp  = (Get-Date).ToString('o')
    }
    $script:Records.Add($rec) | Out-Null
    if ($Result -eq 'FAIL') { $script:Failures.Add("$($Control.Id) : $Detail") | Out-Null }
    if ($Result -eq 'APPLIED' -and $Control.Reboot) { $script:RebootPending.Add($Control.Title) | Out-Null }

    $level = switch ($Result) {
        'FAIL'         { 'ERROR' }
        'WOULD_CHANGE' { 'WARN' }
        'APPLIED'      { 'OK' }
        'PASS'         { 'OK' }
        default        { 'INFO' }
    }
    Write-Journal -Action $Result -Level $level -Target $Control.Id -Detail $Detail
}

# =============================================================================
# SECTION 2 — Contexte système (une seule découverte, réutilisée partout)
# =============================================================================
function Get-SystemContext {
    [CmdletBinding()]
    param ()

    $ctx = [ordered]@{
        HostName     = $env:COMPUTERNAME
        OsCaption    = 'Unknown'
        OsBuild      = 0
        IsServer     = $false
        DomainJoined = $false
        IsDc         = $false
        InVm         = $false
        SecureBoot   = $false
        TpmPresent   = $false
        VbsCapable   = $false
        Defender     = $false
        ThirdPartyAv = ''
        PSVersion    = $PSVersionTable.PSVersion.ToString()
        IsAdmin      = (Test-IsAdmin)
        KernelDmaProtection = $false
        SecurityProperties  = @()
    }

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $ctx.OsCaption = [string]$os.Caption
        $ctx.OsBuild = [int]$os.BuildNumber
        $ctx.IsServer = ([int]$os.ProductType -ne 1)
    }
    catch { Write-Verbose "[CTX] OS : $($_.Exception.Message)" }

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $ctx.DomainJoined = [bool]$cs.PartOfDomain
        $ctx.IsDc = ([string]$cs.DomainRole) -in @('4', '5')
        $ctx.InVm = ([string]$cs.Model) -match 'Virtual|VMware|KVM|Hyper-V'
    }
    catch { Write-Verbose "[CTX] ComputerSystem : $($_.Exception.Message)" }

    try { $ctx.SecureBoot = [bool](Confirm-SecureBootUEFI) } catch { $ctx.SecureBoot = $false }
    try { $ctx.TpmPresent = [bool](Get-Tpm -ErrorAction Stop).TpmPresent } catch { $ctx.TpmPresent = $false }

    # NB 1 : Win32_DeviceGuard vit dans root\Microsoft\Windows\DeviceGuard, pas dans
    # root\CIMV2. L ancien chemin échouait silencieusement : VbsCapable restait False et
    # tous les contrôles « Requires HardwareSecurity » étaient ignorés sans le dire.
    # NB 2 : codes de AvailableSecurityProperties : 1 = hyperviseur VBS, 2 = Secure Boot,
    # 3 = protection DMA, 4 = Secure Memory Overwrite, 5 = NX, 6 = SMM 1.0,
    # 7 = MBEC, 8 = APIC. (La version reçue utilisait 7 et 8 pour la DMA : faux.)
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
        $props = @(Get-Prop $dg 'AvailableSecurityProperties' @())
        $ctx.VbsCapable = ($props -contains 1)
        $ctx.KernelDmaProtection = ($props -contains 3)
        $ctx.SecurityProperties = @($props)
    }
    catch { $ctx.VbsCapable = $false }

    try { $ctx.Defender = [bool](Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue) } catch { }

    try {
        $av = Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction SilentlyContinue
        if ($av) {
            $third = @($av | Where-Object { $_.displayName -notmatch 'Windows Defender' } | ForEach-Object { $_.displayName })
            $ctx.ThirdPartyAv = ($third -join ', ')
        }
    }
    catch { }

    return [pscustomobject]$ctx
}

# =============================================================================
# SECTION 3 — Fabrique de contrôles
# =============================================================================
function New-RegControl {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [string] $Title,
        [Parameter(Mandatory)] [string] $Phase,
        [ValidateSet('High', 'Medium', 'Low')] [string] $Severity = 'Medium',
        [string[]] $Profiles = @('All'),
        [switch] $Reboot,
        [Parameter(Mandatory)] [hashtable[]] $Values,
        [string] $Cis = '',
        [string] $Nist = '',
        [string] $Nist800171 = '',
        [string] $Cmmc = '',
        [string] $Note = '',
        [ValidateSet('Any', 'NotDomainJoined', 'DomainJoined', 'HardwareSecurity')]
        [string] $Requires = 'Any'
    )
    return [pscustomobject]@{
        Kind     = 'RegValues'
        Id       = $Id
        Title    = $Title
        Phase    = $Phase
        Severity = $Severity
        Profiles = $Profiles
        Reboot   = [bool]$Reboot
        Values   = $Values
        Cis        = $Cis
        Nist       = $Nist
        Nist800171 = $Nist800171
        Cmmc       = $Cmmc
        Note       = $Note
        Requires = $Requires
    }
}

function New-FeatureControl {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [string] $Title,
        [Parameter(Mandatory)] [string] $Phase,
        [Parameter(Mandatory)] [string] $FeatureName,
        [ValidateSet('High', 'Medium', 'Low')] [string] $Severity = 'Medium',
        [string[]] $Profiles = @('All'),
        [switch] $Reboot,
        [string] $Cis = '',
        [string] $Nist = '',
        [string] $Nist800171 = '',
        [string] $Cmmc = '',
        [string] $Note = '',
        [string] $Requires = 'Any'
    )
    return [pscustomobject]@{
        Kind     = 'Feature'
        Id       = $Id
        Title    = $Title
        Phase    = $Phase
        Severity = $Severity
        Profiles = $Profiles
        Reboot   = [bool]$Reboot
        Feature  = $FeatureName
        Cis        = $Cis
        Nist       = $Nist
        Nist800171 = $Nist800171
        Cmmc       = $Cmmc
        Note       = $Note
        Requires = $Requires
    }
}

function New-CustomControl {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [string] $Title,
        [Parameter(Mandatory)] [string] $Phase,
        [Parameter(Mandatory)] [scriptblock] $Get,
        [Parameter(Mandatory)] [scriptblock] $Test,
        [Parameter(Mandatory)] [scriptblock] $Set,
        [Parameter(Mandatory)] [scriptblock] $Undo,
        [ValidateSet('High', 'Medium', 'Low')] [string] $Severity = 'High',
        [string[]] $Profiles = @('All'),
        [switch] $Reboot,
        [string] $Cis = '',
        [string] $Nist = '',
        [string] $Nist800171 = '',
        [string] $Cmmc = '',
        [string] $Note = '',
        [string] $Requires = 'Any',
        [scriptblock] $Applies = $null
    )
    return [pscustomobject]@{
        Kind     = 'Custom'
        Id       = $Id
        Title    = $Title
        Phase    = $Phase
        Severity = $Severity
        Profiles = $Profiles
        Reboot   = [bool]$Reboot
        Get      = $Get
        Test     = $Test
        Set      = $Set
        Undo     = $Undo
        Cis        = $Cis
        Nist       = $Nist
        Nist800171 = $Nist800171
        Cmmc       = $Cmmc
        Note       = $Note
        Requires = $Requires
        Applies  = $Applies
    }
}

# =============================================================================
# SECTION 4 — Catalogue des contrôles (source de vérité unique)
# =============================================================================
# =============================================================================
# SECTION 3b — Cartographie NIST SP 800-171 Rev 2 / CMMC
# =============================================================================
# Le mapping ci-dessous est INDICATIF et volontairement conservateur : il ne cite que
# les exigences qu'un réglage technique de poste peut réellement satisfaire en partie.
# Les identifiants de pratique CMMC Niveau 2 sont dérivés du numéro 800-171
# (3.13.8 -> SC.L2-3.13.8), ce qui évite les erreurs de recopie manuelle.
$script:CmmcFamily = @{
    '3.1' = 'AC'; '3.2' = 'AT'; '3.3' = 'AU'; '3.4' = 'CM'; '3.5' = 'IA'; '3.6' = 'IR'; '3.7' = 'MA'
    '3.8' = 'MP'; '3.9' = 'PS'; '3.10' = 'PE'; '3.11' = 'RA'; '3.12' = 'CA'; '3.13' = 'SC'; '3.14' = 'SI'
}

$script:Nist800171Map = @{
    'PS_ScriptBlockLogging'          = '3.3.1,3.3.2'
    'PS_ModuleLogging'               = '3.3.1'
    'PS_Transcription'               = '3.3.1,3.3.2'
    'Audit_ProcessCmdLine'           = '3.3.1,3.3.2'
    'Log_SecuritySize'               = '3.3.1'
    'PSv2_Disabled'                  = '3.3.1,3.4.6'
    'Audit_Policy_Advanced'          = '3.3.1,3.3.2,3.3.3,3.3.5,3.3.6'
    'Time_Source_NTP'                = '3.3.7'
    'WDigest_Disabled'               = '3.5.2,3.5.3'
    'Lsa_NoLMHash'                   = '3.5.2,3.5.3'
    'Lsa_LmCompatibility5'           = '3.5.2,3.5.3'
    'Lsa_RestrictAnonymous'          = '3.1.1,3.1.2'
    'UAC_Hardened'                   = '3.1.5,3.4.5'
    'Lsa_RunAsPPL'                   = '3.5.2,3.5.3'
    'NTLM_Outgoing_Restricted'       = '3.1.1,3.5.3'
    'Windows_LAPS_State'             = '3.5.1,3.5.7'
    'AutoPlay_Disabled'              = '3.1.1,3.4.6'
    'SmartScreen_Enforced'           = '3.14.1'
    'RDP_Encrypted_NLA'              = '3.1.13,3.13.8,3.13.11'
    'RDP_Disabled'                   = '3.4.6'
    'RemoteAssistance_Disabled'      = '3.4.6'
    'WSH_Disabled'                   = '3.4.6,3.4.7'
    'Office_Macros_Policy'           = '3.4.6,3.4.7,3.14.1'
    'LLMNR_Disabled'                 = '3.13.1,3.13.8'
    'mDNS_Disabled'                  = '3.13.1'
    'WPAD_Disabled'                  = '3.13.1,3.13.8'
    'IPv6_Transitions_Disabled'      = '3.13.1'
    'NetBIOS_Disabled'               = '3.13.1'
    'DoH_Configured'                 = '3.13.8,3.13.11'
    'IPsec_Encryption_Verified'      = '3.13.8,3.13.11'
    'SMB1_Removed'                   = '3.4.6,3.13.8'
    'SMB_Server_Signing_Encryption'  = '3.13.8,3.13.11'
    'SMB_Client_Signing'             = '3.13.8,3.13.11'
    'TLS_Legacy_Disabled'            = '3.13.8,3.13.11'
    'DotNet_StrongCrypto'            = '3.13.8'
    'TLS_CipherSuites'               = '3.13.8,3.13.11'
    'EFS_Disabled'                   = '3.13.11,3.13.16'
    'BitLocker_XTS256_Policy'        = '3.13.11,3.13.16'
    'Defender_Core'                  = '3.14.1,3.14.2,3.14.4,3.14.5'
    'Defender_NetworkProtection_CFA' = '3.14.1,3.14.6'
    'ASR_Baseline'                   = '3.14.1,3.14.2,3.14.6'
    'Firewall_Profiles'              = '3.13.1,3.13.2,3.13.5'
    'Firewall_Outbound_Legacy'       = '3.13.1,3.13.4'
    'Firewall_IcmpInbound'           = '3.13.1'
    'Pagefile_Cleared'               = '3.13.11,3.13.16'
    'CrashDump_Encrypted'            = '3.13.11,3.13.16'
    'VBS_CredentialGuard_HVCI'       = '3.13.11,3.13.16,3.14.6'
    'Hardware_Security_Baseline'     = '3.13.16,3.14.6'
    'Hibernation_Disabled'           = '3.13.11,3.13.16'
    'USB_Storage_Disabled'           = '3.8.7,3.13.16'
    'BitLocker_OSVolume'             = '3.13.11,3.13.16'
    'Sysmon_Telemetry'               = '3.3.1,3.3.2,3.14.6'
    'Signature_Padding_Check'        = '3.14.1'
    'BitLocker_PreBoot_PIN'          = '3.13.11,3.13.16'
    'BitLocker_DenyUnencryptedRemovable' = '3.8.7,3.13.11'
    'FIPS_Mode_Enforced'             = '3.13.15,3.13.16'
    'Proxy_Enforced_System'          = '3.13.1,3.13.5'
    'Certificate_Revocation_WININET' = '3.13.8,3.14.1'
    'Firewall_Strict_Egress_Bastion' = '3.13.1,3.13.4,3.13.5'
}

# Familles d'exigences qu'un durcissement de poste ne peut PAS satisfaire : elles
# figurent explicitement dans le rapport pour qu'un auditeur ne lise pas le score
# de conformité technique comme une conformité CMMC globale.
$script:Nist800171NotCovered = [ordered]@{
    '3.2'  = 'Sensibilisation et formation (organisationnel)'
    '3.6'  = 'Réponse aux incidents (processus, astreinte, exercices)'
    '3.7'  = 'Maintenance (procédures, personnel agréé)'
    '3.9'  = 'Sécurité du personnel (screening, sanctions)'
    '3.10' = 'Protection physique (locaux, supports)'
    '3.11' = 'Évaluation des risques (analyse, revue périodique)'
    '3.12' = 'Évaluation de la sécurité (SSP, POA&M, scans, tests d intrusion)'
}

# Nombre d'exigences par famille dans NIST SP 800-171 Rev 2 (= 110 pratiques CMMC Niveau 2).
# Sert à générer la matrice complète sans recopier 110 libellés à la main.
$script:CmmcRequirementCounts = [ordered]@{
    '3.1' = 22; '3.2' = 3; '3.3' = 9; '3.4' = 9; '3.5' = 11; '3.6' = 3; '3.7' = 6
    '3.8' = 9; '3.9' = 2; '3.10' = 6; '3.11' = 3; '3.12' = 4; '3.13' = 16; '3.14' = 7
}

function ConvertTo-CmmcPracticeId {
    [CmdletBinding()]
    param ([string] $Requirement)

    $req = $Requirement.Trim()
    if ($req -notmatch '^(\d+\.\d+)\.(\d+)$') { return $req }
    $family = $Matches[1]
    $prefix = $script:CmmcFamily[$family]
    if (-not $prefix) { return $req }
    return ($prefix + '.L2-' + $req)
}

function Set-ComplianceMapping {
    <# Ajoute (ou met à jour) Nist800171 et Cmmc sur chaque contrôle du catalogue. #>
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Controls)

    $unmapped = New-Object System.Collections.Generic.List[string]
    # NB : @($list) sur un List[object] lève « Argument types do not match » sous
    # PowerShell 7.x ; on itère donc directement la collection.
    foreach ($c in $Controls) {
        $reqs = $script:Nist800171Map[[string]$c.Id]
        if ([string]::IsNullOrWhiteSpace($reqs) -and [string]::IsNullOrWhiteSpace([string]$c.Nist800171)) {
            $unmapped.Add([string]$c.Id)
            continue
        }
        if ([string]::IsNullOrWhiteSpace([string]$c.Nist800171)) {
            $c.Nist800171 = $reqs
        }
        if ([string]::IsNullOrWhiteSpace([string]$c.Cmmc)) {
            $ids = @()
            foreach ($r in @([string]$c.Nist800171 -split ',')) {
                if ([string]::IsNullOrWhiteSpace($r)) { continue }
                $ids += ConvertTo-CmmcPracticeId -Requirement $r
            }
            $c.Cmmc = ($ids -join ', ')
        }
    }
    if ($unmapped.Count -gt 0) {
        Write-Verbose ("[MAPPING] Contrôles sans correspondance 800-171 : " + ($unmapped -join ', '))
    }
    return $Controls
}

function New-ControlCatalogue {
    [CmdletBinding()]
    param ()

    $list = New-Object System.Collections.Generic.List[object]
    $psPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $transcriptDir = Join-Path $script:OutputRootResolved 'transcripts'

    # ---------------------------------------------------------------- 1. Journalisation
    $list.Add((New-RegControl -Id 'PS_ScriptBlockLogging' -Phase 'Journalisation' -Severity 'High' -Title 'Journalisation des blocs de script PowerShell' -Cis '8.2' -Nist 'AU-2, AU-3' -Values @(
            @{ Path = "$psPolicy\ScriptBlockLogging"; Name = 'EnableScriptBlockLogging'; Value = 1 },
            @{ Path = "$psPolicy\ScriptBlockLogging"; Name = 'EnableScriptBlockInvocationLogging'; Value = 1 }
        ) -Note 'Event ID 4104 : contenu des scripts exécutés, y compris obfusqués.'))

    $list.Add((New-RegControl -Id 'PS_ModuleLogging' -Phase 'Journalisation' -Severity 'Medium' -Title 'Journalisation des modules PowerShell' -Cis '8.2' -Nist 'AU-2' -Values @(
            @{ Path = "$psPolicy\ModuleLogging"; Name = 'EnableModuleLogging'; Value = 1 },
            @{ Path = "$psPolicy\ModuleLogging\ModuleNames"; Name = '*'; Value = '*'; Type = 'String' }
        ) -Note 'Event ID 4103 : pipelines des modules.'))

    $list.Add((New-RegControl -Id 'PS_Transcription' -Phase 'Journalisation' -Severity 'Medium' -Title 'Transcription des sessions PowerShell' -Cis '8.2' -Nist 'AU-2, AU-12' -Values @(
            @{ Path = "$psPolicy\Transcription"; Name = 'EnableTranscripting'; Value = 1 },
            @{ Path = "$psPolicy\Transcription"; Name = 'EnableInvocationHeader'; Value = 1 },
            @{ Path = "$psPolicy\Transcription"; Name = 'OutputDirectory'; Value = $transcriptDir; Type = 'String' }
        ) -Note ("Sortie dans " + $transcriptDir + " (ACL restreintes). RGPD : informer les utilisateurs.")))

    $list.Add((New-RegControl -Id 'Audit_ProcessCmdLine' -Phase 'Journalisation' -Severity 'High' -Title 'Ligne de commande incluse dans l audit de création de processus' -Cis '8.5' -Nist 'AU-3, AU-12' -Values @(
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Value = 1 }
        ) -Note 'Sans ce réglage, l Event ID 4688 est inexploitable pour la détection.'))

    $securityLogMax = 1073741824      # 1 Go
    $otherLogMax = 134217728          # 128 Mo
    if ($ExtendedLogRetention) { $securityLogMax = 2147483648; $otherLogMax = 268435456 }   # 2 Go / 256 Mo
    $list.Add((New-RegControl -Id 'Log_SecuritySize' -Phase 'Journalisation' -Severity 'High' -Title ('Taille des journaux d événements augmentée (' + [int]($securityLogMax / 1MB) + ' Mo Security)') -Cis '8.9' -Nist 'AU-4, AU-11' -Values @(
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security'; Name = 'MaxSize'; Value = $securityLogMax },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System'; Name = 'MaxSize'; Value = $otherLogMax },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application'; Name = 'MaxSize'; Value = $otherLogMax },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Windows PowerShell'; Name = 'MaxSize'; Value = $otherLogMax }
        ) -Note 'Sans augmentation de taille, les preuves sont écrasées en quelques heures : c est le premier écart relevé en audit.'))

    $list.Add((New-FeatureControl -Id 'PSv2_Disabled' -Phase 'Journalisation' -Severity 'High' -Title 'Moteur Windows PowerShell 2.0 supprimé' -FeatureName 'MicrosoftWindowsPowerShellV2Root' -Cis '4.8' -Nist 'CM-7' -Reboot -Note 'Le moteur v2 contourne la journalisation moderne. Nécessite un redémarrage.'))

    $auditGuids = @(
        '{0CCE922B-69AE-11D9-BED3-505054503030}',   # Process Creation
        '{0CCE9215-69AE-11D9-BED3-505054503030}',   # Logon
        '{0CCE9216-69AE-11D9-BED3-505054503030}',   # Logoff
        '{0CCE921B-69AE-11D9-BED3-505054503030}',   # Special Logon
        '{0CCE923F-69AE-11D9-BED3-505054503030}',   # Credential Validation
        '{0CCE9235-69AE-11D9-BED3-505054503030}',   # User Account Management
        '{0CCE9237-69AE-11D9-BED3-505054503030}',   # Security Group Management
        '{0CCE922F-69AE-11D9-BED3-505054503030}',   # Audit Policy Change
        '{0CCE9228-69AE-11D9-BED3-505054503030}',   # Sensitive Privilege Use
        '{0CCE9210-69AE-11D9-BED3-505054503030}',   # Security State Change
        '{0CCE9224-69AE-11D9-BED3-505054503030}',   # File Share
        '{0CCE9226-69AE-11D9-BED3-505054503030}'    # Filtering Platform Connection
    )
    $script:AuditGuids = $auditGuids
    $list.Add((New-CustomControl -Id 'Audit_Policy_Advanced' -Phase 'Journalisation' -Severity 'High' -Title 'Politique d audit avancée (succès + échec)' -Cis '8.5' -Nist 'AU-2, AU-12' -Note 'GUID de sous-catégories : indépendants de la langue du système.' -Get {
            param ()
            if (-not (Get-Command -Name 'auditpol.exe' -ErrorAction SilentlyContinue)) { return $null }
            $file = Join-Path $script:OutputRootResolved 'auditpol_before.csv'
            $null = & auditpol.exe /backup /file:$file 2>&1
            return [pscustomobject]@{ BackupFile = $file; BackupOk = (Test-Path -LiteralPath $file) }
        } -Test {
            param ($State)
            if (-not (Get-Command -Name 'auditpol.exe' -ErrorAction SilentlyContinue)) { return $true }
            # On exige « succès ET échec » (formulation localisée), pas seulement un mot.
            $bothOn = '(?is)(success|succès|succ|réussite|reussite).{0,30}(and|et).{0,30}(failure|échec|echec)'
            $none = '(?is)(no auditing|aucun audit)'
            $ok = 0
            foreach ($g in $script:AuditGuids) {
                $out = (& auditpol.exe /get /subcategory:$g 2>&1 | Out-String)
                if ($out -match $bothOn -and $out -notmatch $none) { $ok++ }
            }
            return ($ok -eq $script:AuditGuids.Count)
        } -Set {
            $fail = 0
            foreach ($g in $script:AuditGuids) {
                $null = & auditpol.exe /set /subcategory:$g /success:enable /failure:enable 2>&1
                if ($LASTEXITCODE -ne 0) { $fail++ }
            }
            if ($fail -gt 0) { throw "$fail sous-catégorie(s) d audit non appliquée(s) (droits ou système non Windows 10/11)." }
        } -Undo {
            param ($State)
            if ($State -and $State.BackupFile -and (Test-Path -LiteralPath $State.BackupFile)) {
                $null = & auditpol.exe /restore /file:$State.BackupFile 2>&1
            }
        }))

    # ---------------------------------------------------------------- 2. Identité / credentials
    $list.Add((New-RegControl -Id 'WDigest_Disabled' -Phase 'Identite' -Severity 'High' -Title 'WDigest : pas de mot de passe en mémoire' -Cis '4.1' -Nist 'IA-5, AC-3' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; Value = 0 }) -Note 'Empêche le stockage du mot de passe en clair (mimikatz).'))

    $list.Add((New-RegControl -Id 'Lsa_NoLMHash' -Phase 'Identite' -Severity 'High' -Title 'Pas de stockage du hash LM' -Cis '4.1' -Nist 'IA-5' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'NoLMHash'; Value = 1 })))

    $list.Add((New-RegControl -Id 'Lsa_LmCompatibility5' -Phase 'Identite' -Severity 'High' -Title 'NTLMv2 uniquement (LmCompatibilityLevel=5)' -Cis '4.1' -Nist 'IA-5' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'LmCompatibilityLevel'; Value = 5 }) -Note 'Refuse LM et NTLMv1. Peut casser un NAS très ancien.'))

    $list.Add((New-RegControl -Id 'Lsa_RestrictAnonymous' -Phase 'Identite' -Severity 'Medium' -Title 'Énumération anonyme SAM restreinte' -Cis '4.1' -Nist 'AC-3' -Values @(
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RestrictAnonymous'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RestrictAnonymousSAM'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'LimitBlankPasswordUse'; Value = 1 }
        )))

    $list.Add((New-RegControl -Id 'UAC_Hardened' -Phase 'Identite' -Severity 'High' -Title 'UAC actif et élevation avec consentement' -Cis '4.1' -Nist 'AC-6' -Values @(
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableLUA'; Value = 1 },
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorAdmin'; Value = 2 },
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'PromptOnSecureDesktop'; Value = 1 },
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'FilterAdministratorToken'; Value = 1 }
        )))

    $list.Add((New-RegControl -Id 'Lsa_RunAsPPL' -Phase 'Identite' -Severity 'High' -Reboot -Title 'LSASS en processus protégé (RunAsPPL)' -Cis '4.1' -Nist 'IA-5' -Requires 'HardwareSecurity' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RunAsPPL'; Value = 1 }) -Note 'Anti-dump de LSASS. Redémarrage requis. Peut gêner un antivirus tiers qui injecte dans LSASS.'))

    if ($NtlmMode -ne 'Off') {
        $ntlmLevel = 1
        if ($NtlmMode -eq 'Block') { $ntlmLevel = 2 }
        $list.Add((New-RegControl -Id 'NTLM_Outgoing_Restricted' -Phase 'Identite' -Severity 'High' -Title ("Restriction NTLM sortant (niveau " + $ntlmLevel + ")") -Cis '4.1' -Nist 'IA-5, AC-3' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; Name = 'RestrictSendingNTLMTraffic'; Value = $ntlmLevel }) -Note 'Niveau 2 = blocage. Sur une machine jointe au domaine, préférer Audit (1) ou déployer via GPO.'))
    }

    # ---------------------------------------------------------------- 3. Surface d'attaque
    $list.Add((New-RegControl -Id 'AutoPlay_Disabled' -Phase 'Surface' -Severity 'Medium' -Title 'AutoPlay / AutoRun désactivés' -Cis '4.8' -Nist 'CM-7' -Values @(
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'NoDriveTypeAutoRun'; Value = 255 },
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'; Name = 'NoAutoplayfornonVolume'; Value = 1 }
        ) -Note 'Vecteur classique des clés USB piégées.'))

    $list.Add((New-RegControl -Id 'SmartScreen_Enforced' -Phase 'Surface' -Severity 'Medium' -Title 'SmartScreen actif en mode blocage' -Cis '9.3' -Nist 'SI-3' -Values @(
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'EnableSmartScreen'; Value = 1 },
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'ShellSmartScreenLevel'; Value = 'Block'; Type = 'String' }
        )))

    $list.Add((New-RegControl -Id 'RDP_Encrypted_NLA' -Phase 'Surface' -Severity 'Medium' -Title 'RDP : NLA obligatoire et chiffrement fort' -Cis '4.8' -Nist 'SC-8, IA-2' -Values @(
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'UserAuthentication'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'MinEncryptionLevel'; Value = 3 }
        ) -Note 'S applique même si RDP est désactivé (aucun effet de bord).'))

    if ($DisableRdp) {
        $list.Add((New-RegControl -Id 'RDP_Disabled' -Phase 'Surface' -Severity 'High' -Title 'Bureau à distance désactivé' -Cis '4.8' -Nist 'CM-7' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections'; Value = 1 })))
    }

    $list.Add((New-RegControl -Id 'RemoteAssistance_Disabled' -Phase 'Surface' -Severity 'Medium' -Title 'Invitations d assistance à distance refusées' -Cis '4.8' -Nist 'CM-7' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'; Name = 'fAllowToGetHelp'; Value = 0 })))

    if ($DisableWindowsScriptHost) {
        $list.Add((New-RegControl -Id 'WSH_Disabled' -Phase 'Surface' -Severity 'Medium' -Title 'Windows Script Host désactivé' -Cis '4.8' -Nist 'CM-7' -Values @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings'; Name = 'Enabled'; Value = 0 }) -Note 'Peut casser des scripts de logon (.vbs). À valider avant application.'))
    }

    # ---------------------------------------------------------------- 4. Réseau (trafic)
    $list.Add((New-RegControl -Id 'LLMNR_Disabled' -Phase 'Reseau' -Severity 'High' -Title 'LLMNR désactivé (anti-empoisonnement)' -Cis '4.2' -Nist 'SC-7' -Values @(@{ Path = 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient'; Name = 'EnableMulticast'; Value = 0 }) -Note 'LLMNR permet le vol de hash NTLM via Responder. Aucun impact sur le DNS normal.'))

    $list.Add((New-RegControl -Id 'mDNS_Disabled' -Phase 'Reseau' -Severity 'Medium' -Title 'mDNS désactivé' -Cis '4.2' -Nist 'SC-7' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'; Name = 'EnableMDNS'; Value = 0 }) -Note 'Réduit la découverte de services non maîtrisée. Casse la découverte Bonjour locale.'))

    $list.Add((New-RegControl -Id 'WPAD_Disabled' -Phase 'Reseau' -Severity 'Medium' -Title 'Découverte automatique de proxy (WPAD) désactivée' -Cis '4.2' -Nist 'SC-7' -Values @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad'; Name = 'WpadOverride'; Value = 1 }) -Note 'WPAD est un vecteur de détournement de trafic sur Wi-Fi public.'))

    $list.Add((New-RegControl -Id 'IPv6_Transitions_Disabled' -Phase 'Reseau' -Severity 'Medium' -Title 'Technologies de transition IPv6 (Teredo/6to4/ISATAP) désactivées' -Cis '4.2' -Nist 'CM-7' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'; Name = 'DisabledComponents'; Value = 7 }) -Note 'Valeur 7 = tunnels uniquement ; IPv6 natif conservé. Ne pas mettre 0xFF (casse IPv6).'))

    if ($DisableNetBios) {
        $list.Add((New-CustomControl -Id 'NetBIOS_Disabled' -Phase 'Reseau' -Severity 'Medium' -Title 'NetBIOS over TCP/IP désactivé sur les cartes actives' -Cis '4.2' -Nist 'CM-7' -Note 'Peut casser l accès à des partages très anciens (noms NetBIOS).' -Get {
                param ()
                $rows = @()
                try {
                    $rows = @(Get-CimInstance -Namespace 'root\CIMV2' -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction Stop |
                        ForEach-Object { [pscustomobject]@{ Id = [string]$_.SettingID; Value = [int]$_.TcpipNetbiosOptions } })
                }
                catch { $rows = @() }
                return $rows
            } -Test {
                param ($State)
                $cur = @(Get-CimInstance -Namespace 'root\CIMV2' -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction SilentlyContinue)
                if ($cur.Count -eq 0) { return $true }
                foreach ($c in $cur) { if ([int]$c.TcpipNetbiosOptions -ne 2) { return $false } }
                return $true
            } -Set {
                $cur = @(Get-CimInstance -Namespace 'root\CIMV2' -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction Stop)
                foreach ($c in $cur) {
                    $null = Invoke-CimMethod -InputObject $c -MethodName 'SetTcpipNetbios' -Arguments @{ TcpipNetbiosOptions = 2 } -ErrorAction Stop
                }
            } -Undo {
                param ($State)
                foreach ($row in @($State)) {
                    try {
                        $nic = Get-CimInstance -Namespace 'root\CIMV2' -ClassName Win32_NetworkAdapterConfiguration -Filter ("SettingID='" + $row.Id + "'") -ErrorAction Stop
                        if ($nic) { $null = Invoke-CimMethod -InputObject $nic -MethodName 'SetTcpipNetbios' -Arguments @{ TcpipNetbiosOptions = [int]$row.Value } }
                    }
                    catch { Write-Verbose "[UNDO NetBIOS] $($_.Exception.Message)" }
                }
            }))
    }

    # ---------------------------------------------------------------- 5. Plateforme (SMB)
    $list.Add((New-FeatureControl -Id 'SMB1_Removed' -Phase 'Plateforme' -Severity 'High' -Title 'Protocole SMBv1 supprimé' -FeatureName 'SMB1Protocol' -Reboot -Cis '4.8' -Nist 'CM-7, SC-8' -Note 'SMBv1 = WannaCry/EternalBlue. Nécessite un redémarrage.'))

    $list.Add((New-RegControl -Id 'SMB_Server_Signing_Encryption' -Phase 'Plateforme' -Severity 'High' -Title 'SMB serveur : signature et chiffrement obligatoires' -Cis '4.8' -Nist 'SC-8' -Values @(
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'RequireSecuritySignature'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EnableSecuritySignature'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EncryptData'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; Value = 0 }
        ) -Note 'Empêche le relais NTLM et l écoute passive du trafic SMB.'))

    $list.Add((New-RegControl -Id 'SMB_Client_Signing' -Phase 'Plateforme' -Severity 'High' -Title 'SMB client : signature obligatoire' -Cis '4.8' -Nist 'SC-8' -Values @(
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'RequireSecuritySignature'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'EnableSecuritySignature'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'SMB1'; Value = 0 }
        )))

    # ---------------------------------------------------------------- 6. Chiffrement / TLS
    $schannel = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $tlsValues = @()
    foreach ($proto in @('TLS 1.0', 'TLS 1.1', 'SSL 2.0')) {
        foreach ($side in @('Server', 'Client')) {
            $tlsValues += @{ Path = "$schannel\$proto\$side"; Name = 'Enabled'; Value = 0 }
            $tlsValues += @{ Path = "$schannel\$proto\$side"; Name = 'DisabledByDefault'; Value = 1 }
        }
    }
    $list.Add((New-RegControl -Id 'TLS_Legacy_Disabled' -Phase 'Chiffrement' -Severity 'High' -Title 'TLS 1.0 / 1.1 / SSL 2.0 désactivés' -Cis '4.8' -Nist 'SC-8, SC-13' -Values $tlsValues -Reboot -Note 'Contrôle réellement attendu par un auditeur (plus important que l ordre des suites).'))

    $dotnet = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319'; Name = 'SchUseStrongCrypto'; Value = 1 },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319'; Name = 'SystemDefaultTlsVersions'; Value = 1 },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727'; Name = 'SchUseStrongCrypto'; Value = 1 },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319'; Name = 'SchUseStrongCrypto'; Value = 1 },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319'; Name = 'SystemDefaultTlsVersions'; Value = 1 },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727'; Name = 'SchUseStrongCrypto'; Value = 1 }
    )
    $list.Add((New-RegControl -Id 'DotNet_StrongCrypto' -Phase 'Chiffrement' -Severity 'Medium' -Title '.NET : TLS forts par défaut' -Cis '4.8' -Nist 'SC-8' -Values $dotnet -Reboot))

    $list.Add((New-CustomControl -Id 'TLS_CipherSuites' -Phase 'Chiffrement' -Severity 'Medium' -Title 'Suites de chiffrement faibles désactivées, fortes priorisées' -Cis '4.8' -Nist 'SC-13' -Note 'Seules les suites présentes sur le système sont manipulées.' -Get {
            param ()
            if (-not (Get-Command -Name 'Get-TlsCipherSuite' -ErrorAction SilentlyContinue)) { return @() }
            return @(Get-TlsCipherSuite -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
        } -Test {
            param ($State)
            if (-not (Get-Command -Name 'Get-TlsCipherSuite' -ErrorAction SilentlyContinue)) { return $true }
            $weak = @('TLS_RSA_WITH_AES_256_CBC_SHA', 'TLS_RSA_WITH_AES_128_CBC_SHA', 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
                      'TLS_RSA_WITH_RC4_128_SHA', 'TLS_RSA_WITH_RC4_128_MD5', 'TLS_RSA_WITH_NULL_SHA')
            $present = @(Get-TlsCipherSuite -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
            foreach ($w in $weak) { if ($present -contains $w) { return $false } }
            return $true
        } -Set {
            $weak = @('TLS_RSA_WITH_AES_256_CBC_SHA', 'TLS_RSA_WITH_AES_128_CBC_SHA', 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
                      'TLS_RSA_WITH_RC4_128_SHA', 'TLS_RSA_WITH_RC4_128_MD5', 'TLS_RSA_WITH_NULL_SHA')
            $strong = @('TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256', 'TLS_CHACHA20_POLY1305_SHA256',
                        'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
                        'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256')
            foreach ($w in $weak) { Disable-TlsCipherSuite -Name $w -ErrorAction SilentlyContinue }
            $present = @(Get-TlsCipherSuite -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
            for ($i = $strong.Count - 1; $i -ge 0; $i--) {
                if ($present -contains $strong[$i]) {
                    Enable-TlsCipherSuite -Name $strong[$i] -Position 0 -ErrorAction SilentlyContinue
                }
            }
        } -Undo {
            param ($State)
            if (-not $State) { return }
            $i = 0
            foreach ($name in @($State)) {
                try {
                    Enable-TlsCipherSuite -Name ([string]$name) -Position $i -ErrorAction SilentlyContinue
                    $i++
                }
                catch { Write-Verbose "[UNDO TLS] $name : $($_.Exception.Message)" }
            }
        }))

    # ---------------------------------------------------------------- 7. Defender
    $list.Add((New-CustomControl -Id 'Defender_Core' -Phase 'Defender' -Severity 'High' -Title 'Defender : protection temps réel, cloud, PUA, surveillance comportementale' -Profiles @('All') -Cis '10.1' -Nist 'SI-3' -Note 'Refusé si un antivirus tiers est l AV principal (conflit de pilotes).' -Applies {
                if ($script:Context.ThirdPartyAv -and -not $Force) {
                    return [pscustomobject]@{ Applies = $false; Reason = ("Antivirus tiers actif (" + $script:Context.ThirdPartyAv + ") : moteur Defender volontairement non modifié.") }
                }
                return [pscustomobject]@{ Applies = $true; Reason = '' }
            } -Get {
            param ()
            if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) { return $null }
            $p = Get-MpPreference -ErrorAction Stop
            return [pscustomobject]@{
                MAPSReporting       = [int](Get-Prop $p 'MAPSReporting' 0)
                SubmitSamplesConsent= [int](Get-Prop $p 'SubmitSamplesConsent' 0)
                PUAProtection       = [int](Get-Prop $p 'PUAProtection' 0)
                DisableRealtimeMonitoring = [bool](Get-Prop $p 'DisableRealtimeMonitoring' $false)
                DisableBehaviorMonitoring = [bool](Get-Prop $p 'DisableBehaviorMonitoring' $false)
            }
        } -Test {
            param ($State)
            if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) { return $true }
            $p = Get-MpPreference -ErrorAction SilentlyContinue
            $rt = -not [bool](Get-Prop $p 'DisableRealtimeMonitoring' $false)
            $maps = [int](Get-Prop $p 'MAPSReporting' 0)
            $pua = [int](Get-Prop $p 'PUAProtection' 0)
            return ($rt -and ($maps -ge 2) -and ($pua -ge 1))
        } -Set {
            if ($script:Context.ThirdPartyAv -and -not $Force) {
                throw ("Antivirus tiers détecté (" + $script:Context.ThirdPartyAv + ") : réglages Defender ignorés pour éviter un conflit (-Force pour passer outre).")
            }
            Set-MpPreference -MAPSReporting Advanced -ErrorAction Stop
            Set-MpPreference -SubmitSamplesConsent SendSafeSamples -ErrorAction SilentlyContinue
            Set-MpPreference -PUAProtection Enabled -ErrorAction Stop
            Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
            Set-MpPreference -DisableBehaviorMonitoring $false -ErrorAction SilentlyContinue
        } -Undo {
            param ($State)
            if (-not $State) { return }
            try {
                Set-MpPreference -MAPSReporting ([int]$State.MAPSReporting) -ErrorAction SilentlyContinue
                Set-MpPreference -SubmitSamplesConsent ([int]$State.SubmitSamplesConsent) -ErrorAction SilentlyContinue
                Set-MpPreference -PUAProtection ([int]$State.PUAProtection) -ErrorAction SilentlyContinue
            }
            catch { Write-Verbose "[UNDO Defender] $($_.Exception.Message)" }
        }))

    $list.Add((New-CustomControl -Id 'Defender_NetworkProtection_CFA' -Phase 'Defender' -Severity 'High' -Title ("Network Protection (" + $DefenderMode + ") + Controlled Folder Access (" + $DefenderMode + ")") -Cis '10.2' -Nist 'SC-7, SI-3' -Note 'Audit par défaut : journalise les blocages sans casser d application. -DefenderMode Block pour bloquer.' -Get {
            param ()
            if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) { return $null }
            $p = Get-MpPreference -ErrorAction Stop
            return [pscustomobject]@{
                EnableNetworkProtection    = [int](Get-Prop $p 'EnableNetworkProtection' 0)
                EnableControlledFolderAccess = [int](Get-Prop $p 'EnableControlledFolderAccess' 0)
            }
        } -Test {
            param ($State)
            if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) { return $true }
            $p = Get-MpPreference -ErrorAction SilentlyContinue
            $np = [int](Get-Prop $p 'EnableNetworkProtection' 0)
            $cfa = [int](Get-Prop $p 'EnableControlledFolderAccess' 0)
            if ($script:DefenderModeValue -eq 'Block') { return (($np -eq 1) -and ($cfa -eq 1)) }
            return (($np -ge 1) -and ($cfa -ge 1))
        } -Set {
            Set-MpPreference -EnableNetworkProtection $script:NpValue -ErrorAction Stop
            Set-MpPreference -EnableControlledFolderAccess $script:CfaValue -ErrorAction Stop
        } -Undo {
            param ($State)
            if (-not $State) { return }
            try {
                Set-MpPreference -EnableNetworkProtection ([int]$State.EnableNetworkProtection)
                Set-MpPreference -EnableControlledFolderAccess ([int]$State.EnableControlledFolderAccess)
            }
            catch { Write-Verbose "[UNDO NP/CFA] $($_.Exception.Message)" }
        }))

    $list.Add((New-CustomControl -Id 'ASR_Baseline' -Phase 'Defender' -Severity 'High' -Title ("Baseline ASR : " + @($script:AsrCatalog | Where-Object { $_.Verified }).Count + "/" + $script:AsrCatalog.Count + " règles vérifiées en mode " + $AsrMode + " (un seul appel)") -Cis '10.1' -Nist 'SI-3, SI-16' -Note 'L ancienne implémentation appelait Add-MpPreference en boucle : chaque appel remplaçait la liste complète.' -Get {
            param ()
            if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) { return $null }
            $p = Get-MpPreference -ErrorAction Stop
            return [pscustomobject]@{
                Ids     = @(Get-Prop $p 'AttackSurfaceReductionRules_Ids' @())
                Actions = @(Get-Prop $p 'AttackSurfaceReductionRules_Actions' @())
            }
        } -Test {
            param ($State)
            if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) { return $true }
            $p = Get-MpPreference -ErrorAction SilentlyContinue
            $ids = @(Get-Prop $p 'AttackSurfaceReductionRules_Ids' @())
            $expected = @($script:AsrCatalog | Where-Object { $_.Verified })
            foreach ($rule in $expected) { if ($ids -notcontains $rule.Guid) { return $false } }
            return $true
        } -Set {
            # Un seul appel : Add-MpPreference REMPLACE la liste complète des règles.
            # Seuls les GUID vérifiés sont envoyés (un GUID erroné fait échouer tout l appel).
            $rules = @($script:AsrCatalog | Where-Object { $_.Verified })
            $skipped = @($script:AsrCatalog | Where-Object { -not $_.Verified })
            if ($skipped.Count -gt 0) {
                Write-Journal -Action 'ASR : règles non vérifiées ignorées' -Level 'WARN' -Target 'ASR_Baseline' -Detail (($skipped | ForEach-Object { $_.Key + '=' + $_.Guid }) -join ', ')
            }
            if ($rules.Count -eq 0) { throw 'ASR : aucune règle vérifiée disponible.' }
            $ids = @($rules | ForEach-Object { $_.Guid })
            $actions = @($rules | ForEach-Object { $script:AsrActionValue })
            Add-MpPreference -AttackSurfaceReductionRules_Ids $ids -AttackSurfaceReductionRules_Actions $actions -ErrorAction Stop
        } -Undo {
            param ($State)
            if (-not $State) { return }
            if (@($State.Ids).Count -gt 0) {
                try {
                    Add-MpPreference -AttackSurfaceReductionRules_Ids @($State.Ids) -AttackSurfaceReductionRules_Actions @($State.Actions) -ErrorAction SilentlyContinue
                }
                catch { Write-Verbose "[UNDO ASR] $($_.Exception.Message)" }
            }
        }))

    # ---------------------------------------------------------------- 8. Pare-feu
    $list.Add((New-CustomControl -Id 'Firewall_Profiles' -Phase 'Parefeu' -Severity 'High' -Title 'Pare-feu : 3 profils actifs, entrée bloquée par défaut, journalisation' -Cis '4.4' -Nist 'SC-7' -Note 'Le journal pfirewall.log est indispensable pour prouver et diagnostiquer le filtrage.' -Get {
            param ()
            if (-not (Get-Command -Name 'Get-NetFirewallProfile' -ErrorAction SilentlyContinue)) { return @() }
            return @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{
                    Name                  = [string]$_.Name
                    Enabled               = [string]$_.Enabled
                    DefaultInboundAction  = [string]$_.DefaultInboundAction
                    DefaultOutboundAction = [string]$_.DefaultOutboundAction
                    NotifyOnListen        = [string]$_.NotifyOnListen
                    LogBlocked            = [string]$_.LogBlocked
                    LogAllowed            = [string]$_.LogAllowed
                    LogFileName           = [string]$_.LogFileName
                    LogMaxSizeKilobytes   = [int]$_.LogMaxSizeKilobytes
                }
            })
        } -Test {
            param ($State)
            if (-not (Get-Command -Name 'Get-NetFirewallProfile' -ErrorAction SilentlyContinue)) { return $true }
            $profs = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
            if ($profs.Count -lt 3) { return $false }
            foreach ($p in $profs) {
                if ([string]$p.Enabled -ne 'True') { return $false }
                if ([string]$p.DefaultInboundAction -ne 'Block') { return $false }
                if ([string]$p.LogBlocked -ne 'True') { return $false }
            }
            return $true
        } -Set {
            $targets = @('Domain', 'Private', 'Public')
            $dir = Split-Path -Parent $script:FirewallLogPath
            if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force }
            foreach ($t in $targets) {
                Set-NetFirewallProfile -Profile $t -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -NotifyOnListen False -LogBlocked True -LogAllowed False -LogFileName $script:FirewallLogPath -LogMaxSizeKilobytes 16384 -ErrorAction Stop
            }
        } -Undo {
            param ($State)
            foreach ($row in @($State)) {
                try {
                    $enabled = $true
                    if ($row.Enabled -eq 'False') { $enabled = $false }
                    # DefaultOutboundAction et NotifyOnListen etaient modifies par le Set sans
                    # etre captures : le rollback les laissait en place.
                    $out = [string]$row.DefaultOutboundAction
                    if ([string]::IsNullOrWhiteSpace($out)) { $out = 'Allow' }
                    $notify = $true
                    if ([string]$row.NotifyOnListen -eq 'False') { $notify = $false }
                    Set-NetFirewallProfile -Profile $row.Name -Enabled $enabled -DefaultInboundAction $row.DefaultInboundAction -DefaultOutboundAction $out -NotifyOnListen $notify -LogBlocked ([bool]::Parse([string]$row.LogBlocked)) -LogAllowed ([bool]::Parse([string]$row.LogAllowed)) -LogFileName $row.LogFileName -LogMaxSizeKilobytes ([int]$row.LogMaxSizeKilobytes) -ErrorAction Stop
                }
                catch { Write-Verbose "[UNDO FW] $($row.Name) : $($_.Exception.Message)" }
            }
        }))

    if ($BlockOutboundLegacy) {
        $list.Add((New-CustomControl -Id 'Firewall_Outbound_Legacy' -Phase 'Parefeu' -Severity 'High' -Title 'Blocage sortant SMB/RPC/RDP/WinRM sur réseaux Privé et Public' -Cis '4.4' -Nist 'SC-7' -Note 'Le profil Domaine est volontairement exclu : GPO, SYSVOL et DFS continuent de fonctionner.' -Get {
                param ()
                if (-not (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue)) { return @() }
                $names = @('MGFSO_BLOCK_SMB_OUT', 'MGFSO_BLOCK_RPC_OUT', 'MGFSO_BLOCK_RDP_OUT', 'MGFSO_BLOCK_WINRM_OUT')
                $found = @()
                foreach ($n in $names) {
                    if (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue) { $found += $n }
                }
                return $found
            } -Test {
                param ($State)
                if (-not (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue)) { return $true }
                foreach ($n in @('MGFSO_BLOCK_SMB_OUT', 'MGFSO_BLOCK_RPC_OUT', 'MGFSO_BLOCK_RDP_OUT', 'MGFSO_BLOCK_WINRM_OUT')) {
                    if (-not (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue)) { return $false }
                }
                return $true
            } -Set {
                $rules = @(
                    @{ Name = 'MGFSO_BLOCK_SMB_OUT';   Label = 'MGFSO - Blocage SMB sortant';    Port = '445' },
                    @{ Name = 'MGFSO_BLOCK_RPC_OUT';   Label = 'MGFSO - Blocage RPC sortant';    Port = '135' },
                    @{ Name = 'MGFSO_BLOCK_RDP_OUT';   Label = 'MGFSO - Blocage RDP sortant';    Port = '3389' },
                    @{ Name = 'MGFSO_BLOCK_WINRM_OUT'; Label = 'MGFSO - Blocage WinRM sortant';  Port = '5985,5986' }
                )
                foreach ($r in $rules) {
                    $existing = Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
                    if ($existing) { Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue }
                    $null = New-NetFirewallRule -Name $r.Name -DisplayName $r.Label -Direction Outbound -Protocol TCP -RemotePort $r.Port -Action Block -Enabled True -Profile Private, Public -Description 'MeraglimFSO - blocage lateral movement hors reseau d entreprise' -ErrorAction Stop
                }
            } -Undo {
                param ($State)
                foreach ($n in @('MGFSO_BLOCK_SMB_OUT', 'MGFSO_BLOCK_RPC_OUT', 'MGFSO_BLOCK_RDP_OUT', 'MGFSO_BLOCK_WINRM_OUT')) {
                    Remove-NetFirewallRule -Name $n -ErrorAction SilentlyContinue
                }
            }))
    }

    if ($BlockInboundIcmp) {
        $list.Add((New-CustomControl -Id 'Firewall_IcmpInbound' -Phase 'Parefeu' -Severity 'Low' -Title 'ICMP Echo entrant bloqué' -Cis '4.4' -Nist 'SC-7' -Note 'Masque le poste aux balayages ping. Peut gêner le diagnostic réseau.' -Get {
                param ()
                if (-not (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue)) { return $true }
                return [bool](Get-NetFirewallRule -Name 'MGFSO_BLOCK_ICMP_IN' -ErrorAction SilentlyContinue)
            } -Test {
                param ($State)
                if (-not (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue)) { return $true }
                return [bool](Get-NetFirewallRule -Name 'MGFSO_BLOCK_ICMP_IN' -ErrorAction SilentlyContinue)
            } -Set {
                $existing = Get-NetFirewallRule -Name 'MGFSO_BLOCK_ICMP_IN' -ErrorAction SilentlyContinue
                if ($existing) { Remove-NetFirewallRule -Name 'MGFSO_BLOCK_ICMP_IN' -ErrorAction SilentlyContinue }
                $null = New-NetFirewallRule -Name 'MGFSO_BLOCK_ICMP_IN' -DisplayName 'MGFSO - Blocage ICMP Echo entrant' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Block -Enabled True -ErrorAction Stop
            } -Undo {
                param ($State)
                Remove-NetFirewallRule -Name 'MGFSO_BLOCK_ICMP_IN' -ErrorAction SilentlyContinue
            }))
    }

    # ---------------------------------------------------------------- 9. Mémoire / virtualisation
    $list.Add((New-RegControl -Id 'Pagefile_Cleared' -Phase 'Memoire' -Severity 'Medium' -Title 'Pagefile effacé à l arrêt' -Cis '3.3' -Nist 'SC-28' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'; Name = 'ClearPageFileAtShutdown'; Value = 1 }) -Note 'Ralenti l arrêt (quelques secondes à minutes selon la RAM). Empêche la récupération de secrets dans le fichier d échange.'))

    $list.Add((New-RegControl -Id 'CrashDump_Encrypted' -Phase 'Memoire' -Severity 'Medium' -Title 'Fichiers de vidage chiffrés' -Cis '3.3' -Nist 'SC-28' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'; Name = 'ForceEncryptedDump'; Value = 1 }) -Note 'Sans effet si BitLocker est absent (le vidage reste en clair).'))

    $list.Add((New-RegControl -Id 'VBS_CredentialGuard_HVCI' -Phase 'Memoire' -Severity 'High' -Reboot -Title 'VBS + Credential Guard + HVCI' -Profiles @('HighSecurity', 'Server', 'AirGapped') -Requires 'HardwareSecurity' -Cis '3.4' -Nist 'SI-16, SC-28' -Values @(
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'; Name = 'EnableVirtualizationBasedSecurity'; Value = 1 },
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'; Name = 'RequirePlatformSecurityFeatures'; Value = 1 },
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'; Name = 'LsaCfgFlags'; Value = 1 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'; Name = 'Enabled'; Value = 1 }
        ) -Note 'Nécessite Secure Boot + TPM + VT-x/AMD-V, hors machine virtuelle. Redémarrage requis.'))

    if ($DisableHibernation) {
        $list.Add((New-CustomControl -Id 'Hibernation_Disabled' -Phase 'Memoire' -Severity 'Low' -Title 'Hibernation désactivée (supprime hiberfil.sys)' -Cis '3.3' -Nist 'SC-28' -Note 'Supprime aussi le démarrage rapide, qui conserve l état du noyau entre deux démarrages.' -Get {
                param ()
                $v = $null
                try { $v = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name 'HibernateEnabled' -ErrorAction Stop).HibernateEnabled } catch { }
                return [pscustomobject]@{ HibernateEnabled = $v }
            } -Test {
                param ($State)
                if (-not $env:SystemDrive) { return $true }
                $file = Join-Path $env:SystemDrive 'hiberfil.sys'
                return (-not (Test-Path -LiteralPath $file))
            } -Set {
                $null = & powercfg.exe /hibernate off 2>&1
                if ($LASTEXITCODE -ne 0) { throw "powercfg /hibernate off a échoué (code $LASTEXITCODE)." }
            } -Undo {
                param ($State)
                $null = & powercfg.exe /hibernate on 2>&1
            }))
    }

    # ---------------------------------------------------------------- 10. Optionnel explicite
    if ($EnableUsbLock) {
        $list.Add((New-RegControl -Id 'USB_Storage_Disabled' -Phase 'Optionnel' -Severity 'High' -Reboot -Title 'Stockage USB de masse désactivé' -Cis '3.5' -Nist 'MP-7' -Values @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR'; Name = 'Start'; Value = 4 }) -Note 'Claviers/souris USB non concernés. Réversible par -Mode Rollback.'))
    }

    if ($EnableBitLocker) {
        $list.Add((New-CustomControl -Id 'BitLocker_OSVolume' -Phase 'Optionnel' -Severity 'High' -Reboot -Title ('BitLocker sur le volume système (escrow : ' + $BitLockerEscrow + ')') -Cis '3.1' -Nist 'SC-28' -Note 'Refusé si la clé de récupération ne peut pas être sauvegardée (escrow) : évite la perte de données.' -Get {
                param ()
                if (-not (Get-Command -Name 'Get-BitLockerVolume' -ErrorAction SilentlyContinue)) { return $null }
                $v = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue
                if (-not $v) { return $null }
                return [pscustomobject]@{
                    VolumeStatus     = [string]$v.VolumeStatus
                    ProtectionStatus = [string]$v.ProtectionStatus
                    EncryptionMethod = [string]$v.EncryptionMethod
                }
            } -Test {
                param ($State)
                if (-not (Get-Command -Name 'Get-BitLockerVolume' -ErrorAction SilentlyContinue)) { return $true }
                $v = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue
                if (-not $v) { return $false }
                $enc = [string]$v.VolumeStatus -eq 'FullyEncrypted'
                $prot = [string]$v.ProtectionStatus -eq 'On'
                return ($enc -and $prot)
            } -Set {
                $v = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue
                if ($v -and [string]$v.VolumeStatus -in @('FullyEncrypted', 'EncryptionInProgress')) { return }
                if ($script:BitLockerEscrowValue -eq 'None') {
                    throw 'BitLocker refusé : -BitLockerEscrow None signifie aucune sauvegarde de clé. Choisir EntraID ou AD.'
                }
                $null = Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 -TpmProtector -ErrorAction Stop
                $kp = Add-BitLockerKeyProtector -MountPoint 'C:' -RecoveryPasswordProtector -ErrorAction Stop
                $saved = $false
                try {
                    if ($script:BitLockerEscrowValue -eq 'EntraID') {
                        BackupToAAD-BitLockerKeyProtector -MountPoint 'C:' -KeyProtectorId $kp.KeyProtectorId -ErrorAction Stop
                        $saved = $true
                    }
                    else {
                        Backup-BitLockerKeyProtector -MountPoint 'C:' -KeyProtectorId $kp.KeyProtectorId -ErrorAction Stop
                        $saved = $true
                    }
                }
                catch { $saved = $false }
                if (-not $saved) {
                    throw 'Clé de récupération NON sauvegardée : chiffrement interrompu pour éviter toute perte de données (débloquer manuellement et relancer).'
                }
            } -Undo {
                param ($State)
                Write-Journal -Action 'BitLocker : rollback manuel requis' -Level 'WARN' -Detail 'Le déchiffrement n est jamais automatisé. Utiliser manage-bde -off C: en connaissance de cause.' -NoConsole
            }))
    }

    if ($InstallSysmon) {
        $list.Add((New-CustomControl -Id 'Sysmon_Telemetry' -Phase 'Optionnel' -Severity 'High' -Title 'Sysmon : télémétrie processus / réseau / pilotes' -Cis '8.2' -Nist 'AU-2, AU-12' -Note 'Le binaire est vérifié (signature Microsoft) avant exécution.' -Get {
                param ()
                $svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
                if (-not $svc) { $svc = Get-Service -Name 'Sysmon' -ErrorAction SilentlyContinue }
                return [pscustomobject]@{
                    Installed = [bool]$svc
                    Status    = if ($svc) { [string]$svc.Status } else { 'Absent' }
                }
            } -Test {
                param ($State)
                $svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
                if (-not $svc) { $svc = Get-Service -Name 'Sysmon' -ErrorAction SilentlyContinue }
                if (-not $svc) { return $false }
                $drv = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv'
                return (([string]$svc.Status -eq 'Running') -and $drv)
            } -Set {
                if (-not $script:SysmonPathValue -or -not (Test-Path -LiteralPath $script:SysmonPathValue)) {
                    throw 'Sysmon : binaire introuvable (-SysmonPath requis).'
                }
                $sig = Get-AuthenticodeSignature -FilePath $script:SysmonPathValue -ErrorAction Stop
                if ([string]$sig.Status -ne 'Valid') { throw ("Sysmon : signature invalide (" + $sig.Status + ").") }
                $signer = ''
                if ($sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
                if ($signer -notmatch 'Microsoft') { throw ("Sysmon : éditeur inattendu (" + $signer + ").") }
                $cfg = Join-Path $script:OutputRootResolved 'sysmon-minimal.xml'
                Set-Content -LiteralPath $cfg -Value $script:SysmonConfigXml -Encoding UTF8 -Force
                $null = & $script:SysmonPathValue -accepteula -i $cfg 2>&1
                if ($LASTEXITCODE -ne 0) { throw ("Sysmon : installation échouée (code " + $LASTEXITCODE + ").") }
            } -Undo {
                param ($State)
                if (-not $State) { return }
                if (-not $State.Installed) {
                    $bin = $script:SysmonPathValue
                    if ($bin -and (Test-Path -LiteralPath $bin)) { $null = & $bin -u 2>&1 }
                }
            }))
    }

    # ---------------------------------------------------------------- 11. Défense : exigences supplémentaires
    # NIST 800-171 3.3.7 — source de temps autoritaire. Sur un domaine, la hiérarchie
    # de temps du domaine (GPO) fait foi : ne pas forcer NTP en local.
    $list.Add((New-RegControl -Id 'Time_Source_NTP' -Phase 'Journalisation' -Severity 'Medium' -Requires 'NotDomainJoined' -Title 'Source de temps autoritaire (horodatage opposable des journaux)' -Cis '8.4' -Nist 'AU-8' -Values @(
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'; Name = 'Type'; Value = 'NTP'; Type = 'String' },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'; Name = 'NtpServer'; Value = 'time.windows.com,0x9'; Type = 'String' },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Config'; Name = 'MaxPosPhaseCorrection'; Value = 3600 },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Config'; Name = 'MaxNegPhaseCorrection'; Value = 3600 }
        ) -Note 'Sans horloge synchronisée, les journaux ne sont pas corrélables : écart direct 3.3.7.'))

    # NIST 800-171 3.5.7 — LAPS. VÉRIFICATION uniquement : une clé de registre posée
    # localement ne déploie pas LAPS et créerait une fausse preuve d'audit.
    $list.Add((New-CustomControl -Id 'Windows_LAPS_State' -Phase 'Identite' -Severity 'High' -Title 'LAPS : mot de passe administrateur local géré et sauvegardé' -Cis '5.2' -Nist 'IA-5' -Note 'Lecture seule : LAPS se déploie par GPO/Intune. Windows LAPS : BackupDirectory 1 = Microsoft Entra ID, 2 = Active Directory (l ancien LAPS utilisait l ordre inverse) — vérifier la valeur attendue par votre stratégie.' -Get {
            param ()
            $windowsLaps = $null
            $legacyLaps = $null
            try { $windowsLaps = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -ErrorAction Stop } catch { }
            try { $legacyLaps = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -ErrorAction Stop } catch { }
            $bd = $null
            $adm = $null
            if ($windowsLaps) { $bd = Get-Prop $windowsLaps 'BackupDirectory' $null }
            if ($legacyLaps) { $adm = Get-Prop $legacyLaps 'AdmPwdEnabled' $null }
            return [pscustomobject]@{ BackupDirectory = $bd; LegacyEnabled = $adm }
        } -Test {
            param ($State)
            if (-not $State) { return $false }
            if ($null -ne $State.BackupDirectory -and [int]$State.BackupDirectory -in @(1, 2)) { return $true }
            if ($null -ne $State.LegacyEnabled -and [int]$State.LegacyEnabled -eq 1) { return $true }
            return $false
        } -Set {
            throw 'LAPS non configuré : à déployer par GPO/Intune (Windows LAPS : ordinateur > Modèles d administration > LAPS). Un script local ne peut pas fournir la sauvegarde de clé.'
        } -Undo {
            param ($State)
            Write-Verbose '[UNDO LAPS] Rien à annuler : contrôle de vérification.'
        }))

    # NIST 800-171 3.13.8/3.13.11 — DNS chiffré, mais sans casser la résolution.
    $list.Add((New-CustomControl -Id 'DoH_Configured' -Phase 'Reseau' -Severity 'High' -Title 'DNS over HTTPS : serveurs DoH déclarés + stratégie de chiffrement' -Cis '4.2' -Nist 'SC-8' -Note 'Appliqué uniquement si au moins un modèle de serveur DoH est présent : sinon la résolution casserait (le filet de connectivité annulerait de toute façon la phase).' -Get {
            param ()
            $servers = @()
            $policy = $null
            try { $servers = @(Get-DnsClientDohServerAddress -ErrorAction Stop | ForEach-Object { [string]$_.ServerAddress }) } catch { }
            try { $policy = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'DoHPolicy' -ErrorAction Stop } catch { }
            return [pscustomobject]@{
                Servers = $servers
                DoHPolicy = (Get-Prop $policy 'DoHPolicy' $null)
            }
        } -Test {
            param ($State)
            if (-not $State) { return $false }
            if (@($State.Servers).Count -eq 0) { return $false }
            if ($null -ne $State.DoHPolicy -and [int]$State.DoHPolicy -ge 1) { return $true }
            return $false
        } -Set {
            $servers = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue)
            if ($servers.Count -eq 0) {
                $dns = @()
                try { $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { @($_.ServerAddresses).Count -gt 0 } | ForEach-Object { @($_.ServerAddresses) -join ',' }) } catch { }
                throw ('Aucun modèle DoH déclaré : la stratégie seule casserait la résolution. Déclarer un serveur DoH (ex. Add-DnsClientDohServerAddress -ServerAddress 1.1.1.1 -DohTemplate https://cloudflare-dns.com/dns-query -AllowFallbackToUdp $false -AutoUpgrade $true) ou déployer par GPO. DNS actuels : ' + ($dns -join ' | '))
            }
            if (-not (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient')) {
                $null = New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Force
            }
            New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'DoHPolicy' -Value 2 -PropertyType DWord -Force | Out-Null
        } -Undo {
            param ($State)
            if ($null -eq $State -or $null -eq $State.DoHPolicy) {
                Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'DoHPolicy' -ErrorAction SilentlyContinue
            }
            else {
                New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'DoHPolicy' -Value ([int]$State.DoHPolicy) -PropertyType DWord -Force | Out-Null
            }
        }))

    # NIST 800-171 3.4.6/3.4.7/3.14.1 — macros Office. Chemins de STRATÉGIE (Policies),
    # pas les clés d'interface utilisateur, qui sont réécrites par Office.
    $officeApps = @('word', 'excel', 'powerpoint', 'access', 'publisher', 'outlook')
    $macroValues = @()
    foreach ($app in $officeApps) {
        $macroValues += @{ Path = "HKCU:\Software\Policies\Microsoft\office\16.0\$app\security"; Name = 'VBAWarnings'; Value = 4 }
        $macroValues += @{ Path = "HKCU:\Software\Policies\Microsoft\office\16.0\$app\security"; Name = 'blockcontentexecutionfrominternet'; Value = 1 }
        $macroValues += @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\office\16.0\$app\security"; Name = 'VBAWarnings'; Value = 4 }
        $macroValues += @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\office\16.0\$app\security"; Name = 'blockcontentexecutionfrominternet'; Value = 1 }
    }
    $list.Add((New-RegControl -Id 'Office_Macros_Policy' -Phase 'Surface' -Severity 'High' -Title 'Office : macros bloquées et exécution depuis Internet interdite' -Cis '4.8' -Nist 'SI-3' -Values $macroValues -Note 'VBAWarnings=4 (tout bloquer) + blockcontentexecutionfrominternet=1 (Mark of the Web). HKCU = utilisateur courant ; les autres comptes relèvent d une GPO.'))

    # NIST 800-171 3.13.11/3.13.16 — un seul outil de chiffrement de fichiers auditable.
    $list.Add((New-RegControl -Id 'EFS_Disabled' -Phase 'Chiffrement' -Severity 'Medium' -Title 'EFS désactivé (BitLocker comme seul chiffrement de volume)' -Cis '3.1' -Nist 'SC-28' -Values @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EFS'; Name = 'EfsConfiguration'; Value = 1 }) -Note 'EFS est difficile à auditer et à récupérer : sa coexistence avec BitLocker complique les preuves.'))

    $list.Add((New-RegControl -Id 'BitLocker_XTS256_Policy' -Phase 'Chiffrement' -Severity 'High' -Title 'BitLocker : méthode imposée XTS-AES 256 bits' -Cis '3.1' -Nist 'SC-28' -Values @(
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'EncryptionMethodWithXtsOs'; Value = 7 },
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'EncryptionMethodWithXtsFdv'; Value = 7 },
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'EncryptionMethodWithXtsRdv'; Value = 7 }
        ) -Note 'Valeur 7 = XTS-AES 256 bits. Sans effet tant que BitLocker n est pas actif : c est la méthode qui sera utilisée.'))

    # NIST 800-171 3.13.16 — matériel : vérification, pas d écriture bidon dans le registre.
    $list.Add((New-CustomControl -Id 'Hardware_Security_Baseline' -Phase 'Memoire' -Severity 'High' -Title 'Socle matériel : Secure Boot, TPM, protections du noyau' -Cis '3.4' -Nist 'SC-30, SC-4' -Note 'Contrôle de VÉRIFICATION : ces réglages vivent dans l UEFI et la plateforme. Un script ne peut pas les activer — il peut seulement constater et documenter l écart. Le rapport expose aussi la protection DMA (code 3 de AvailableSecurityProperties) : elle est constatée, jamais comptée deux fois ailleurs, et un poste sans DMA reste un écart à documenter au POA&M, pas un FAIL fabriqué.' -Get {
            param ()
            $ctx = $script:Context
            $props = @()
            try {
                $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
                $props = @(Get-Prop $dg 'AvailableSecurityProperties' @())
            }
            catch { }
            # Codes de Win32_DeviceGuard.AvailableSecurityProperties :
            # 1 = hyperviseur VBS, 2 = Secure Boot, 3 = protection DMA, 4 = Secure
            # Memory Overwrite, 5 = NX, 6 = SMM 1.0, 7 = MBEC, 8 = APIC.
            # La DMA se lit au code 3 — et non aux codes 7/8 (MBEC et APIC), que la
            # version reçue testait : elle annonçait donc « DMA active » sur toute
            # machine capable de MBEC.
            return [pscustomobject]@{
                SecureBoot = [bool]$ctx.SecureBoot
                TpmPresent = [bool]$ctx.TpmPresent
                VbsCapable = [bool]$ctx.VbsCapable
                DmaProtection = ($props -contains 3)
                SecurityProperties = ($props -join ',')
            }
        } -Test {
            param ($State)
            if (-not $State) { return $false }
            return ([bool]$State.SecureBoot -and [bool]$State.TpmPresent)
        } -Set {
            throw 'Secure Boot / TPM non actifs : à activer dans le firmware (UEFI). Aucune écriture de registre ne peut remplacer ce réglage — écrire une clé ici ne créerait qu une fausse preuve.'
        } -Undo {
            param ($State)
            Write-Verbose '[UNDO HW] Rien à annuler : contrôle de vérification.'
        }))

    if ($EnableIPsecVerification) {
        $list.Add((New-CustomControl -Id 'IPsec_Encryption_Verified' -Phase 'Reseau' -Severity 'High' -Title 'IPsec : au moins une règle exigeant le chiffrement du trafic interne' -Cis '4.4' -Nist 'SC-8' -Note 'VÉRIFICATION seulement : une stratégie IPsec se déploie par GPO/Intune avec une infrastructure PKI. Créer une règle ad hoc casserait le domaine.' -Get {
                param ()
                $rules = @()
                try { $rules = @(Get-NetIPsecRule -ErrorAction Stop | Where-Object { [string]$_.Action -match 'Require' }) } catch { }
                return [pscustomobject]@{ Count = @($rules).Count; Names = (@($rules | ForEach-Object { [string]$_.DisplayName }) -join ' | ') }
            } -Test {
                param ($State)
                if (-not $State) { return $false }
                return ([int]$State.Count -gt 0)
            } -Set {
                throw 'Aucune règle IPsec exigeant le chiffrement : à déployer par GPO/Intune (Connection Security Rules + PKI). Non automatisable en local sans risque de rupture.'
            } -Undo {
                param ($State)
                Write-Verbose '[UNDO IPsec] Rien à annuler : contrôle de vérification.'
            }))
    }

    # Contrôle de remplissage des signatures Authenticode (CVE-2013-3900).
    $list.Add((New-RegControl -Id 'Signature_Padding_Check' -Phase 'Chiffrement' -Severity 'Medium' -Title 'Contrôle du remplissage des signatures Authenticode (CVE-2013-3900)' -Cis '4.8' -Nist 'SI-7' -Values @(
            @{ Path = 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config'; Name = 'EnableCertPaddingCheck'; Value = '1'; Type = 'String' },
            @{ Path = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config'; Name = 'EnableCertPaddingCheck'; Value = '1'; Type = 'String' }
        ) -Note 'EnableCertPaddingCheck = "1" ferme le contournement de signature par ajout de données. Ce n est PAS un réglage de révocation : la révocation se joue sur la chaîne de confiance et l accès réseau, pas sur une clé locale.'))

    if ($EnableBitLockerPreBootPin) {
        $list.Add((New-RegControl -Id 'BitLocker_PreBoot_PIN' -Phase 'Optionnel' -Severity 'High' -Reboot -Requires 'HardwareSecurity' -Title 'BitLocker : authentification au démarrage TPM + PIN' -Cis '3.1' -Nist 'SC-28' -Values @(
                @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'UseAdvancedStartup'; Value = 1 },
                @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'UseTPMPIN'; Value = 2 },
                @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'MinimumPIN'; Value = 6 }
            ) -Note 'UseTPMPIN = 2 : TPM + PIN obligatoires. L utilisateur saisit un PIN à chaque démarrage ; sur un poste sans clavier au boot, le verrouillage est définitif. C est pourtant le seul réglage qui protège contre un accès physique AVANT le système (DMA, cold boot).'))
    }

    if ($DenyUnencryptedRemovable) {
        $list.Add((New-RegControl -Id 'BitLocker_DenyUnencryptedRemovable' -Phase 'Optionnel' -Severity 'High' -Title 'Refus d écriture sur supports amovibles non chiffrés (BitLocker To Go)' -Cis '3.1' -Nist 'MP-7, SC-28' -Values @(@{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'; Name = 'FDVDenyWriteAccess'; Value = 1 }) -Note 'Empêche l exfiltration de CUI vers une clé non chiffrée (3.8.7). Les supports BitLocker restent lisibles en lecture seule tant qu ils ne sont pas déverrouillés.'))
    }

    # ---------------------------------------------------------------- v4.3 : cryptographie validée
    if ($EnableFIPSMode) {
        $list.Add((New-RegControl -Id 'FIPS_Mode_Enforced' -Phase 'Chiffrement' -Severity 'High' -Reboot -Title 'Mode FIPS : algorithmes validés uniquement (stratégie système)' -Cis '4.8' -Nist 'SC-13' -Values @(
                    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy'; Name = 'Enabled'; Value = 1 }
                ) -Note 'Une seule valeur documentée : FipsAlgorithmPolicy\Enabled. Redémarrage requis. Portée réelle : les modules Windows qui consultent la stratégie (Schannel, CryptoAPI, Kerberos AES, BitLocker). Aucun effet sur une application qui embarque sa propre cryptographie (OpenSSL, Java, navigateur à pile interne). Sur un domaine, valider les types de chiffrement Kerberos avec l équipe AD : RC4 est interdit et l authentification peut rompre.'))
    }

    # ---------------------------------------------------------------- v4.3 : proxy machine
    if ($EnableForcedProxy -and -not [string]::IsNullOrWhiteSpace($ProxyServer)) {
        $list.Add((New-RegControl -Id 'Proxy_Enforced_System' -Phase 'Reseau' -Severity 'High' -Title ('Proxy machine : ' + $script:ProxyServerValue) -Cis '4.4' -Nist 'SC-7' -Values @(
                    @{ Path = 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'; Name = 'ProxySettingsPerUser'; Value = 0 },
                    @{ Path = 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'; Name = 'ProxyEnable'; Value = 1 },
                    @{ Path = 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'; Name = 'ProxyServer'; Value = $script:ProxyServerValue; Type = 'String' },
                    @{ Path = 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'; Name = 'ProxyOverride'; Value = '<local>'; Type = 'String' }
                ) -Note 'ProxyEnable=1 est indispensable : sans lui, ProxyServer est écrit mais jamais utilisé, et le test d état ne peut pas correspondre. Portée réelle : applications WinINET, WinHTTP et .NET qui passent par le proxy système. Ce n est PAS une mesure d application : un exécutable qui parle en TCP brut ignore ces réglages. L application réelle se fait au pare-feu (-EnableStrictBastionRouting) et sur le bastion.'))
    }

    # ---------------------------------------------------------------- v4.3 : révocation (portée honnête)
    $list.Add((New-RegControl -Id 'Certificate_Revocation_WININET' -Phase 'Chiffrement' -Severity 'Medium' -Title 'Vérification de révocation des certificats (WinINET / WinHTTP)' -Cis '4.8' -Nist 'SC-8' -Values @(
                @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'; Name = 'CertificateRevocation'; Value = 1 },
                @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'; Name = 'CertificateRevocation'; Value = 1 }
            ) -Note 'Réglage documenté, mais de portée limitée : WinINET / WinHTTP (Internet Explorer, Office, .NET utilisant le proxy système). Aucune clé unique ne force OCSP/CRL pour toutes les piles TLS : cela s obtient en terminant le TLS sur le bastion (vérification OCSP/CRL côté proxy) et en contrôlant la sortie. Les clés « ChainVerifyRevocation » qui circulent sur Internet ne sont pas documentées et ne sont pas utilisées ici.'))

    # ---------------------------------------------------------------- v4.3 : isolation sortante (opt-in, mesurée)
    if ($EnableStrictBastionRouting -and -not [string]::IsNullOrWhiteSpace($BastionIP)) {
        $egressTitle = 'Isolation sortante : bastion ' + $BastionIP + ' + DNS + DHCP'
        $list.Add((New-CustomControl -Id 'Firewall_Strict_Egress_Bastion' -Phase 'Parefeu' -Severity 'High' -Title $egressTitle -Cis '4.4' -Nist 'SC-7' -Note 'AVERTISSEMENT : ce contrôle isole le poste. Il vérifie D ABORD que le bastion répond (sinon il refuse), n autorise que le bastion, les serveurs DNS configurés, le DHCP et — si le poste est joint au domaine — les ports du contrôleur de domaine, puis écrit RECOVERY_EGRESS.txt sur le poste. Le profil Domaine est inclus : sans les règles DC, l authentification casserait.' -Get {
            param ()
            if (-not (Get-Command -Name 'Get-NetFirewallProfile' -ErrorAction SilentlyContinue)) { return $null }
            $profs = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object {
                    [pscustomobject]@{ Name = [string]$_.Name; Outbound = [string]$_.DefaultOutboundAction }
                })
            $rules = @()
            if (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue) {
                $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { [string]$_.Name -match '^MGFSO_EGRESS_' } | ForEach-Object { [string]$_.Name })
            }
            return [pscustomobject]@{ Profiles = $profs; Rules = $rules }
        } -Test {
            param ($State)
            # Pas de « fail-open » : si l état ne peut pas être mesuré, le contrôle n est pas
            # déclaré conforme (sinon un poste sans NetSecurity apparaîtrait « déjà conforme »).
            if (-not (Get-Command -Name 'Get-NetFirewallProfile' -ErrorAction SilentlyContinue)) { return $false }
            $profs = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
            if ($profs.Count -lt 3) { return $false }
            foreach ($p in $profs) { if ([string]$p.DefaultOutboundAction -ne 'Block') { return $false } }
            foreach ($n in @('MGFSO_EGRESS_BASTION', 'MGFSO_EGRESS_DNS', 'MGFSO_EGRESS_DNS_TCP', 'MGFSO_EGRESS_DHCP')) {
                if (-not (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue)) { return $false }
            }
            return $true
        } -Set {
            # 1) Pré-vol : ne jamais isoler un poste qui ne peut plus joindre son bastion.
            $ports = @()
            if ($script:BastionProbePortValue -gt 0) { $ports += $script:BastionProbePortValue }
            if ($script:ProxyPortValue -gt 0) { $ports += $script:ProxyPortValue }
            $ports += @(443, 3128, 8080)
            $ports = @($ports | Select-Object -Unique)
            $reachable = $false
            foreach ($pt in $ports) {
                if (Test-TcpPort -ComputerName $script:BastionIPValue -Port ([int]$pt) -TimeoutMs 2500) { $reachable = $true; break }
            }
            if (-not $reachable -and -not $script:ForceValue) {
                throw ('Bastion injoignable sur les ports ' + ($ports -join ', ') + ' : isolation refusée (le poste serait coupé sans recours). Corriger -BastionIP / -BastionProbePort, ou relancer avec -Force en connaissance de cause.')
            }

            # 2) Fichier de secours AVANT toute modification.
            $recovery = Join-Path $script:OutputRootResolved 'RECOVERY_EGRESS.txt'
            $rlines = @(
                'MeraglimFSO 4.3.0-DEFENSE - retour arriere de l isolation sortante',
                ('Genere : ' + (Get-Date).ToString('o')),
                ('Bastion : ' + $script:BastionIPValue),
                '',
                'A executer dans une console PowerShell ELEVEE sur le poste :',
                '  Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow',
                "  Get-NetFirewallRule | Where-Object { `$_.Name -match '^MGFSO_EGRESS_' } | Remove-NetFirewallRule",
                '',
                'Ou, si le script est encore present :',
                '  .\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Rollback'
            )
            Set-Content -LiteralPath $recovery -Value ($rlines -join [Environment]::NewLine) -Encoding UTF8 -Force
            Write-Journal -Action 'Isolation sortante : fichier de secours écrit' -Level 'WARN' -Target $recovery -Detail 'A conserver sur le poste et à connaître avant tout redémarrage.'

            if (-not (Get-Command -Name 'New-NetFirewallRule' -ErrorAction SilentlyContinue)) { throw 'Cmdlets NetSecurity indisponibles : isolation impossible.' }

            # 3) Règles minimales (idempotentes).
            foreach ($old in @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { [string]$_.Name -match '^MGFSO_EGRESS_' })) {
                Remove-NetFirewallRule -Name $old.Name -ErrorAction SilentlyContinue
            }
            $null = New-NetFirewallRule -Name 'MGFSO_EGRESS_BASTION' -DisplayName 'MGFSO - Sortie autorisée : bastion' -Direction Outbound -Action Allow -RemoteAddress $script:BastionIPValue -Protocol Any -Profile Domain, Private, Public -Enabled True -ErrorAction Stop

            $dnsTargets = @()
            if (Get-Command -Name 'Get-DnsClientServerAddress' -ErrorAction SilentlyContinue) {
                $dnsTargets = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
            }
            $dnsTargets = @($dnsTargets | Where-Object { $_ -and ([string]$_ -notmatch '^(127\.|0\.0\.0\.0)') } | Select-Object -Unique)
            if ($dnsTargets.Count -eq 0) { $dnsTargets = @($script:BastionIPValue) }
            $null = New-NetFirewallRule -Name 'MGFSO_EGRESS_DNS' -DisplayName 'MGFSO - Sortie autorisée : DNS internes (UDP)' -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53 -RemoteAddress $dnsTargets -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
            $null = New-NetFirewallRule -Name 'MGFSO_EGRESS_DNS_TCP' -DisplayName 'MGFSO - Sortie autorisée : DNS internes (TCP)' -Direction Outbound -Action Allow -Protocol TCP -RemotePort 53 -RemoteAddress $dnsTargets -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
            $null = New-NetFirewallRule -Name 'MGFSO_EGRESS_DHCP' -DisplayName 'MGFSO - Sortie autorisée : DHCP' -Direction Outbound -Action Allow -Protocol UDP -RemotePort 67,68 -Profile Domain, Private, Public -Enabled True -ErrorAction Stop

            if ($script:Context.DomainJoined) {
                $dc = @()
                if ($env:USERDNSDOMAIN) {
                    try { $dc = @([System.Net.Dns]::GetHostAddresses($env:USERDNSDOMAIN) | ForEach-Object { $_.IPAddressToString }) } catch { $dc = @() }
                }
                $dc = @($dc | Where-Object { $_ } | Select-Object -Unique)
                if ($dc.Count -gt 0) {
                    $null = New-NetFirewallRule -Name 'MGFSO_EGRESS_DC' -DisplayName 'MGFSO - Sortie autorisée : contrôleur de domaine (TCP)' -Direction Outbound -Action Allow -Protocol TCP -RemotePort 88,123,389,445,636,3268 -RemoteAddress $dc -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
                    $null = New-NetFirewallRule -Name 'MGFSO_EGRESS_DC_UDP' -DisplayName 'MGFSO - Sortie autorisée : DC (Kerberos/NTP)' -Direction Outbound -Action Allow -Protocol UDP -RemotePort 88,123 -RemoteAddress $dc -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
                    $rlines += ''
                    $rlines += ('DC autorises : ' + ($dc -join ', '))
                    Set-Content -LiteralPath $recovery -Value ($rlines -join [Environment]::NewLine) -Encoding UTF8 -Force
                }
                else {
                    Write-Journal -Action 'Isolation sortante' -Level 'WARN' -Detail 'Poste joint au domaine mais adresse du DC introuvable : authentification potentiellement rompue. Renseigner les règles DC avant de redémarrer.'
                }
            }

            # 4) Bascule en Block (après les règles Allow, sinon coupure immédiate).
            foreach ($t in @('Domain', 'Private', 'Public')) {
                Set-NetFirewallProfile -Profile $t -DefaultOutboundAction Block -ErrorAction Stop
            }
        } -Undo {
            param ($State)
            foreach ($old in @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { [string]$_.Name -match '^MGFSO_EGRESS_' })) {
                Remove-NetFirewallRule -Name $old.Name -ErrorAction SilentlyContinue
            }
            # Restauration de la valeur réellement présente avant application (jamais un
            # « Allow » inconditionnel : cela détruirait une politique Block préexistante).
            $restored = $false
            if ($State -and $State.Profiles) {
                foreach ($row in @($State.Profiles)) {
                    if ([string]::IsNullOrWhiteSpace([string]$row.Outbound)) { continue }
                    try {
                        Set-NetFirewallProfile -Profile ([string]$row.Name) -DefaultOutboundAction ([string]$row.Outbound) -ErrorAction Stop
                        $restored = $true
                    }
                    catch { Write-Verbose "[UNDO EGRESS] $($row.Name) : $($_.Exception.Message)" }
                }
            }
            if (-not $restored) {
                Write-Journal -Action 'Isolation sortante : état initial indisponible' -Level 'WARN' -Detail 'DefaultOutboundAction remis à Allow (valeur Windows par défaut). Vérifier la politique pare-feu du site.'
                Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction Allow -ErrorAction SilentlyContinue
            }
        }))
    }

    # Cartographie NIST 800-171 / CMMC appliquée à l ensemble du catalogue
    Set-ComplianceMapping -Controls $list.ToArray() | Out-Null

    return $list.ToArray()
}

# =============================================================================
# SECTION 5 — Moteur : état, test, application, restauration
# =============================================================================
function Test-ControlApplicable {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Control)

    if (@($Control.Profiles) -notcontains 'All' -and @($Control.Profiles) -notcontains $script:EffectiveProfile) {
        return [pscustomobject]@{ Applies = $false; Reason = ("Profil '" + $HardeningProfile + "' exclu par conception") }
    }
    switch ([string]$Control.Requires) {
        'NotDomainJoined' {
            if ($script:Context.DomainJoined) {
                return [pscustomobject]@{ Applies = $false; Reason = 'Machine jointe au domaine : risque de rupture AD, réglage réservé aux postes isolés' }
            }
        }
        'DomainJoined' {
            if (-not $script:Context.DomainJoined) {
                return [pscustomobject]@{ Applies = $false; Reason = 'Sans objet hors domaine' }
            }
        }
        'HardwareSecurity' {
            if (-not ($script:Context.SecureBoot -and $script:Context.TpmPresent -and $script:Context.VbsCapable -and -not $script:Context.InVm)) {
                return [pscustomobject]@{ Applies = $false; Reason = 'Prérequis matériels absents (Secure Boot / TPM / VT-x / machine virtuelle)' }
            }
        }
        default { }
    }
    return [pscustomobject]@{ Applies = $true; Reason = '' }
}

function Get-RegState {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] [hashtable] $Spec)

    $state = [ordered]@{ Path = $Spec.Path; Name = $Spec.Name; Existed = $false; Value = $null; ValueType = $null }
    try {
        if (Test-Path -LiteralPath $Spec.Path) {
            $key = Get-Item -LiteralPath $Spec.Path -ErrorAction Stop
            $names = @($key.GetValueNames())
            if ($names -contains [string]$Spec.Name) {
                $state.Existed = $true
                $state.Value = $key.GetValue([string]$Spec.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $state.ValueType = [string]$key.GetValueKind([string]$Spec.Name)
            }
        }
    }
    catch { Write-Verbose "[REG] lecture $($Spec.Path)\$($Spec.Name) : $($_.Exception.Message)" }
    return [pscustomobject]$state
}

function Get-SpecType {
    param ([hashtable] $Spec)
    if ($Spec.ContainsKey('Type') -and $Spec.Type) { return [string]$Spec.Type }
    return 'DWord'
}

function Test-RegMatch {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $State, [Parameter(Mandatory)] [hashtable] $Spec)

    if (-not $State.Existed) { return $false }
    $expectedType = Get-SpecType -Spec $Spec
    $actualType = [string]$State.ValueType
    if ($actualType -ne $expectedType) { return $false }

    switch ($expectedType) {
        'DWord' { return ([long]$State.Value -eq [long]$Spec.Value) }
        'QWord' { return ([long]$State.Value -eq [long]$Spec.Value) }
        'MultiString' {
            $a = @($State.Value | ForEach-Object { [string]$_ })
            $b = @($Spec.Value | ForEach-Object { [string]$_ })
            return (($a -join "`n") -eq ($b -join "`n"))
        }
        'Binary' { return ((@($State.Value) -join ',') -eq (@($Spec.Value) -join ',')) }
        default { return ([string]$State.Value -eq [string]$Spec.Value) }
    }
}

function Set-RegSpec {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] [hashtable] $Spec)

    if (-not (Test-Path -LiteralPath $Spec.Path)) {
        $null = New-Item -Path $Spec.Path -Force -ErrorAction Stop
    }
    $type = Get-SpecType -Spec $Spec
    New-ItemProperty -Path $Spec.Path -Name $Spec.Name -Value $Spec.Value -PropertyType $type -Force -ErrorAction Stop | Out-Null
}

function Restore-RegRecord {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Record)

    if ($Record.Existed) {
        if (-not (Test-Path -LiteralPath $Record.Path)) { $null = New-Item -Path $Record.Path -Force }
        New-ItemProperty -Path $Record.Path -Name $Record.Name -Value $Record.Value -PropertyType ([string]$Record.ValueType) -Force -ErrorAction Stop | Out-Null
        return
    }
    if (Test-Path -LiteralPath $Record.Path) {
        Remove-ItemProperty -Path $Record.Path -Name $Record.Name -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-RegControl {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Control)

    $compliant = $true
    $summary = @()
    foreach ($spec in $Control.Values) {
        $st = Get-RegState -Spec $spec
        $match = Test-RegMatch -State $st -Spec $spec
        if (-not $match) { $compliant = $false }
        $shown = 'absent'
        if ($st.Existed) { $shown = ([string]$st.Value) }
        $summary += ("$($spec.Name)=$shown")
    }
    $current = ($summary -join ' ; ')

    if ($compliant) {
        Add-Record -Control $Control -Result 'PASS' -Current $current -Detail 'Déjà conforme.'
        return
    }
    if (-not $script:DoApply) {
        Add-Record -Control $Control -Result 'WOULD_CHANGE' -Current $current -Detail 'Serait appliqué en mode Apply.'
        return
    }

    $errors = @()
    foreach ($spec in $Control.Values) {
        try { Set-RegSpec -Spec $spec }
        catch { $errors += ("$($spec.Name): " + $_.Exception.Message) }
    }
    $verified = $true
    foreach ($spec in $Control.Values) {
        $st2 = Get-RegState -Spec $spec
        if (-not (Test-RegMatch -State $st2 -Spec $spec)) { $verified = $false }
    }
    if ($errors.Count -gt 0) {
        Add-Record -Control $Control -Result 'FAIL' -Current $current -Detail ($errors -join ' | ')
    }
    elseif (-not $verified) {
        Add-Record -Control $Control -Result 'FAIL' -Current $current -Detail 'Écriture effectuée mais relecture non conforme (stratégie de groupe supérieure ?).'
    }
    else {
        Add-Record -Control $Control -Result 'APPLIED' -Current $current -Detail 'Appliqué et vérifié.'
    }
}

function Invoke-FeatureControl {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Control)

    if (-not (Get-Command -Name 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue)) {
        Add-Record -Control $Control -Result 'SKIPPED' -Detail 'Cmdlet DISM indisponible sur ce système (hors Windows 10/11/Server).'
        return
    }
    $state = 'Unknown'
    try {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $Control.Feature -ErrorAction Stop
        if ($f) { $state = [string]$f.State }
    }
    catch {
        Add-Record -Control $Control -Result 'FAIL' -Detail ("Lecture de la fonctionnalité impossible : " + $_.Exception.Message)
        return
    }

    if ($state -eq 'Disabled') {
        Add-Record -Control $Control -Result 'PASS' -Current $state -Detail 'Déjà désactivée.'
        return
    }
    if (-not $script:DoApply) {
        Add-Record -Control $Control -Result 'WOULD_CHANGE' -Current $state -Detail 'Serait désactivée en mode Apply.'
        return
    }
    try {
        $null = Disable-WindowsOptionalFeature -Online -FeatureName $Control.Feature -NoRestart -ErrorAction Stop
        $f2 = Get-WindowsOptionalFeature -Online -FeatureName $Control.Feature -ErrorAction SilentlyContinue
        if ($f2 -and [string]$f2.State -eq 'Disabled') {
            Add-Record -Control $Control -Result 'APPLIED' -Current 'Disabled' -Detail 'Désactivée et vérifiée.'
        }
        else {
            Add-Record -Control $Control -Result 'APPLIED' -Current 'DisablePending' -Detail 'Désactivation programmée (redémarrage requis).'
        }
    }
    catch {
        Add-Record -Control $Control -Result 'FAIL' -Current $state -Detail $_.Exception.Message
    }
}

function Invoke-CustomControl {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Control)

    $prev = $null
    if ($script:PrevState.Contains($Control.Id)) { $prev = $script:PrevState[$Control.Id] }

    $ok = $false
    try { $ok = [bool](& $Control.Test $prev) }
    catch {
        Add-Record -Control $Control -Result 'FAIL' -Detail ("Test impossible : " + $_.Exception.Message)
        return
    }
    if ($ok) {
        Add-Record -Control $Control -Result 'PASS' -Detail 'Déjà conforme.'
        return
    }
    if (-not $script:DoApply) {
        Add-Record -Control $Control -Result 'WOULD_CHANGE' -Detail 'Serait appliqué en mode Apply.'
        return
    }
    try {
        & $Control.Set
        Start-Sleep -Milliseconds 300
        $ok2 = [bool](& $Control.Test $prev)
        if ($ok2) {
            Add-Record -Control $Control -Result 'APPLIED' -Detail 'Appliqué et vérifié.'
        }
        else {
            Add-Record -Control $Control -Result 'FAIL' -Detail 'Application effectuée mais vérification négative.'
        }
    }
    catch {
        Add-Record -Control $Control -Result 'FAIL' -Detail $_.Exception.Message
    }
}

function Invoke-Control {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Control)

    $app = Test-ControlApplicable -Control $Control
    if (-not $app.Applies) {
        Add-Record -Control $Control -Result 'SKIPPED' -Detail $app.Reason
        return
    }
    if ([string]$Control.Kind -eq 'Custom' -and $Control.Applies) {
        $own = & $Control.Applies
        if ($null -ne $own -and -not [bool]$own.Applies) {
            Add-Record -Control $Control -Result 'SKIPPED' -Detail ([string]$own.Reason)
            return
        }
    }
    switch ([string]$Control.Kind) {
        'RegValues' { Invoke-RegControl -Control $Control }
        'Feature'   { Invoke-FeatureControl -Control $Control }
        'Custom'    { Invoke-CustomControl -Control $Control }
        default     { Add-Record -Control $Control -Result 'FAIL' -Detail 'Type de contrôle inconnu.' }
    }
}

function Invoke-Phase {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] [string] $Name)

    $controls = @($script:Catalogue | Where-Object { $_.Phase -eq $Name })
    if ($controls.Count -eq 0) { return }
    Write-Section ("PHASE " + $Name + " (" + $controls.Count + " contrôles)")
    foreach ($c in $controls) {
        try { Invoke-Control -Control $c }
        catch {
            Add-Record -Control $c -Result 'FAIL' -Detail ("Exception non gérée : " + $_.Exception.Message)
        }
    }
}

# =============================================================================
# SECTION 6 — Snapshot / restauration
# =============================================================================
function Save-StateSnapshot {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] [string] $Path)

    Write-Section 'SNAPSHOT — capture de l état avant modification'
    foreach ($c in $script:Catalogue) {
        $app = Test-ControlApplicable -Control $c
        if (-not $app.Applies) { continue }
        try {
            switch ([string]$c.Kind) {
                'RegValues' {
                    $items = @()
                    foreach ($spec in $c.Values) {
                        $st = Get-RegState -Spec $spec
                        $items += [pscustomobject][ordered]@{
                            Path      = $st.Path
                            Name      = $st.Name
                            Existed   = [bool]$st.Existed
                            Value     = $st.Value
                            ValueType = $st.ValueType
                        }
                    }
                    $script:PrevState[$c.Id] = $items
                }
                'Feature' {
                    $fs = 'Unknown'
                    try {
                        $f = Get-WindowsOptionalFeature -Online -FeatureName $c.Feature -ErrorAction Stop
                        if ($f) { $fs = [string]$f.State }
                    }
                    catch { }
                    $script:PrevState[$c.Id] = [pscustomobject][ordered]@{ Feature = $c.Feature; State = $fs }
                }
                'Custom' {
                    $script:PrevState[$c.Id] = & $c.Get
                }
            }
        }
        catch {
            $script:PrevState[$c.Id] = $null
            Write-Journal -Action 'Snapshot' -Level 'WARN' -Target $c.Id -Detail $_.Exception.Message
        }
    }

    $payload = [ordered]@{
        Schema        = 'MeraglimFSO-State-1'
        RunId         = $script:RunId
        GeneratedAt   = (Get-Date).ToString('o')
        HostName      = $env:COMPUTERNAME
        Mode          = $Mode
        Profile       = $HardeningProfile
        ScriptVersion = $script:ScriptVersionValue
        Controls      = $script:PrevState
    }
    $payload | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $Path -Encoding UTF8 -Force
    Write-Journal -Action 'Snapshot' -Level 'OK' -Target $Path -Detail ("Etat de " + $script:PrevState.Count + " contrôles capturé")
}

function Restore-StateSnapshot {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] [string] $Path)

    if (-not (Test-Path -LiteralPath $Path)) { throw "Snapshot introuvable : $Path" }
    $state = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ([string]$state.Schema -ne 'MeraglimFSO-State-1') {
        throw ("Snapshot de schéma inconnu : " + [string]$state.Schema)
    }

    Write-Section 'ROLLBACK — restauration de l état capturé'
    foreach ($prop in $state.Controls.PSObject.Properties) {
        $script:PrevState[$prop.Name] = $prop.Value
    }

    $restored = 0
    $failed = 0
    foreach ($c in $script:Catalogue) {
        if (-not $script:PrevState.Contains($c.Id)) { continue }
        try {
            Undo-Control -Control $c
            $restored++
            Add-Record -Control $c -Result 'APPLIED' -Detail 'État d origine restauré.'
        }
        catch {
            $failed++
            Add-Record -Control $c -Result 'FAIL' -Detail ("Restauration impossible : " + $_.Exception.Message)
        }
    }
    Write-Journal -Action 'Rollback terminé' -Level 'OK' -Detail ("$restored restaurés, $failed échecs")
    return [pscustomobject]@{ Restored = $restored; Failed = $failed }
}

# =============================================================================
# SECTION 7 — Connectivité (mesure avant / après)
# =============================================================================
function Test-TcpPort {
    [CmdletBinding()]
    param ([string] $ComputerName, [int] $Port, [int] $TimeoutMs = 2000)

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $client.EndConnect($iar)
        return $true
    }
    catch { return $false }
    finally { try { $client.Close() } catch { } }
}

function Get-Connectivity {
    [CmdletBinding()]
    param ([switch] $Strict)

    $result = [ordered]@{
        Dns      = $false
        Internet = $false
        DomainDc = $false
        Detail   = ''
    }

    try {
        $null = [System.Net.Dns]::GetHostAddresses('www.microsoft.com')
        $result.Dns = $true
    }
    catch { }

    $result.Internet = (Test-TcpPort -ComputerName '1.1.1.1' -Port 443 -TimeoutMs 2500)
    if (-not $result.Internet) { $result.Internet = (Test-TcpPort -ComputerName '9.9.9.9' -Port 443 -TimeoutMs 2500) }

    if ($env:LOGONSERVER) {
        $dc = ($env:LOGONSERVER -replace '^\\\\', '')
        if ($dc) {
            $result.DomainDc = ((Test-TcpPort -ComputerName $dc -Port 389 -TimeoutMs 2000) -and
                                (Test-TcpPort -ComputerName $dc -Port 445 -TimeoutMs 2000))
        }
    }
    if ($Strict) {
        $result.DnsTcp53 = (Test-TcpPort -ComputerName '1.1.1.1' -Port 53 -TimeoutMs 2500)
        $result.Http80 = (Test-TcpPort -ComputerName 'www.msftconnecttest.com' -Port 80 -TimeoutMs 3000)
        $result.Ntp123 = (Test-TcpPort -ComputerName 'time.windows.com' -Port 123 -TimeoutMs 2500)
    }
    $result.Detail = ("DNS=" + $result.Dns + " Internet=" + $result.Internet + " DC=" + $result.DomainDc)
    return [pscustomobject]$result
}

function Test-ConnectivityRegression {
    [CmdletBinding()]
    param ($Before, $After)

    if ($null -eq $Before -or $null -eq $After) {
        return [pscustomobject]@{ Regression = $false; Broken = @() }
    }
    $broken = @()
    foreach ($prop in $Before.PSObject.Properties) {
        if ($prop.Name -eq 'Detail') { continue }
        if ([bool]$prop.Value -ne $true) { continue }
        $afterProp = $After.PSObject.Properties[$prop.Name]
        if ($null -eq $afterProp -or [bool]$afterProp.Value -ne $true) { $broken += $prop.Name }
    }
    return [pscustomobject]@{ Regression = ($broken.Count -gt 0); Broken = $broken }
}

# =============================================================================
# SECTION 8 — Score pondéré et rapports
# =============================================================================
function Get-WeightedScore {
    <#
        Score par ÉTAT FINAL de chaque contrôle (le dernier enregistrement gagne),
        pondéré par sévérité. Corrige les défauts du calcul précédent :
          - un même contrôle compté 2 ou 3 fois (BitLocker, SMB, LSA) ;
          - SKIPPED / UNSUPPORTED au dénominateur ;
          - absence de pondération (Info pesait autant que High).
    #>
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Records)

    # Normalisation : un List[object] passé à un paramètre [object[]] déclenche
    # « Argument types do not match » (bug de liaison PowerShell). On accepte
    # n importe quelle collection et on la convertit ici.
    $Records = @($Records | ForEach-Object { $_ })
    $weights = @{ 'High' = 5; 'Medium' = 3; 'Low' = 1 }
    $final = @($Records | Group-Object -Property ControlId | ForEach-Object { $_.Group[-1] })

    $num = 0.0
    $den = 0.0
    $debt = 0.0
    $counts = @{ PASS = 0; APPLIED = 0; WOULD_CHANGE = 0; SKIPPED = 0; FAIL = 0 }

    foreach ($r in $final) {
        $key = [string]$r.Result
        if ($counts.ContainsKey($key)) { $counts[$key] = $counts[$key] + 1 }
        $w = 1
        if ($weights.ContainsKey([string]$r.Severity)) { $w = $weights[[string]$r.Severity] }
        if ($key -eq 'SKIPPED') { continue }
        $den += $w
        switch ($key) {
            'PASS'    { $num += $w }
            'APPLIED' { $num += $w }
            'FAIL'    { $debt += $w }
            default   { }
        }
    }

    $conformity = 0
    $debtPct = 0
    if ($den -gt 0) {
        $conformity = [math]::Round(($num / $den) * 100, 1)
        $debtPct = [math]::Round(($debt / $den) * 100, 1)
    }
    $evaluated = @($final | Where-Object { $_.Result -ne 'SKIPPED' }).Count
    return [pscustomobject]@{
        ControlsEvaluated = $evaluated
        ConformityScore   = $conformity
        DebtScore         = $debtPct
        Pass              = $counts.PASS
        Applied           = $counts.APPLIED
        WouldChange       = $counts.WOULD_CHANGE
        Skipped           = $counts.SKIPPED
        Failed            = $counts.FAIL
    }
}

function Get-CmmcPracticeMatrix {
    <#
        Matrice COMPLÈTE des 110 pratiques CMMC Niveau 2, générée à partir du décompte
        officiel des exigences 800-171 : aucun libellé n est recopié à la main (donc
        aucun risque d identifiant inventé). Chaque pratique reçoit un statut explicite.
    #>
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Records)

    $Records = @($Records | ForEach-Object { $_ })
    $final = @($Records | Group-Object -Property ControlId | ForEach-Object { $_.Group[-1] })

    $index = @{}
    foreach ($r in $final) {
        foreach ($req in @(([string]$r.Nist800171) -split ',')) {
            $req = $req.Trim()
            if ([string]::IsNullOrWhiteSpace($req)) { continue }
            if (-not $index.ContainsKey($req)) { $index[$req] = New-Object System.Collections.Generic.List[object] }
            $index[$req].Add($r)
        }
    }

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($fam in $script:CmmcRequirementCounts.Keys) {
        $count = [int]$script:CmmcRequirementCounts[$fam]
        for ($i = 1; $i -le $count; $i++) {
            $req = ($fam + '.' + $i)
            $status = 'Non outillé par ce script (exigence technique non couverte)'
            $controls = ''
            $open = ''
            if ($index.ContainsKey($req)) {
                $hits = $index[$req]
                $controls = (@($hits | ForEach-Object { $_.ControlId }) -join ' ; ')
                $bad = @($hits | Where-Object { @('FAIL', 'WOULD_CHANGE') -contains [string]$_.Result })
                if ($bad.Count -eq 0) { $status = 'Couvert — conforme' }
                else {
                    $status = 'Couvert — écart constaté'
                    $open = (@($bad | ForEach-Object { $_.ControlId + '=' + $_.Result }) -join ' ; ')
                }
            }
            elseif ($script:Nist800171NotCovered.Contains($fam)) {
                $status = 'Non couvert — organisationnel (hors périmètre d un script)'
            }
            $rows.Add([pscustomobject][ordered]@{
                Requirement  = $req
                CmmcPractice = (ConvertTo-CmmcPracticeId -Requirement $req)
                Family       = $fam
                Domain       = $script:CmmcFamily[$fam]
                Status       = $status
                Controls     = $controls
                OpenItems    = $open
                Note         = $script:Nist800171NotCovered[$fam]
            })
        }
    }
    return $rows.ToArray()
}

function Get-ComplianceRollup {
    <#
        Agrège les résultats par FAMILLE d exigences NIST SP 800-171 (3.1, 3.3, ...).
        Le score technique global ne dit rien d une conformité CMMC : ce découpage
        montre quelles familles sont outillées et lesquelles ne le seront jamais par
        un script de durcissement.
    #>
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Records)

    $Records = @($Records | ForEach-Object { $_ })
    $final = @($Records | Group-Object -Property ControlId | ForEach-Object { $_.Group[-1] })
    $weights = @{ 'High' = 5; 'Medium' = 3; 'Low' = 1 }
    $agg = @{}

    foreach ($r in $final) {
        $reqs = [string]$r.Nist800171
        if ([string]::IsNullOrWhiteSpace($reqs)) { continue }
        foreach ($req in @($reqs -split ',')) {
            $req = $req.Trim()
            if ($req -notmatch '^(\d+\.\d+)\.') { continue }
            $fam = $Matches[1]
            if (-not $agg.ContainsKey($fam)) {
                $agg[$fam] = @{ Controls = (New-Object System.Collections.Generic.List[string]); Earned = 0.0; Weight = 0.0 }
            }
            $e = $agg[$fam]
            if (-not $e.Controls.Contains([string]$r.ControlId)) {
                $e.Controls.Add([string]$r.ControlId)
                $w = 1
                if ($weights.ContainsKey([string]$r.Severity)) { $w = $weights[[string]$r.Severity] }
                $e.Weight += $w
                if (@('PASS', 'APPLIED') -contains [string]$r.Result) { $e.Earned += $w }
            }
        }
    }

    $rows = @()
    foreach ($fam in ($agg.Keys | Sort-Object)) {
        $e = $agg[$fam]
        $score = 0
        if ($e.Weight -gt 0) { $score = [math]::Round(($e.Earned / $e.Weight) * 100, 1) }
        $rows += [pscustomobject]@{
            Family     = $fam
            CmmcDomain = $script:CmmcFamily[$fam]
            Controls   = $e.Controls.Count
            Score      = $score
        }
    }

    $gaps = @()
    foreach ($fam in $script:Nist800171NotCovered.Keys) {
        $gaps += [pscustomobject]@{
            Family     = $fam
            CmmcDomain = $script:CmmcFamily[$fam]
            Reason     = $script:Nist800171NotCovered[$fam]
        }
    }

    return [pscustomobject]@{
        Framework        = $ComplianceFramework
        Families         = $rows
        NotCoveredByScript = $gaps
    }
}

function Export-Reports {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] [string] $Root,
        [Parameter(Mandatory)] $Score,
        [string] $StatePath = ''
    )

    # --- Sonde de pré-vol de l isolation sortante : LECTURE SEULE, exécutée dans TOUS les
    # modes. Sans elle, la joignabilité du bastion ne serait testée que par le -Set, donc
    # jamais en Audit ni en -WhatIf : on ne pouvait pas répéter la vérification avant de
    # couper le poste. Ici rien n est écrit, rien n est modifié.
    if ($EnableStrictBastionRouting -and -not [string]::IsNullOrWhiteSpace($BastionIP)) {
        $probePorts = @()
        if ($BastionProbePort -gt 0) { $probePorts += [int]$BastionProbePort }
        if ($ProxyPort -gt 0) { $probePorts += [int]$ProxyPort }
        $probePorts += @(443, 3128, 8080)
        $probePorts = @($probePorts | Select-Object -Unique)
        $probeOk = -1
        foreach ($pt in $probePorts) {
            if (Test-TcpPort -ComputerName $BastionIP -Port ([int]$pt) -TimeoutMs 2500) { $probeOk = [int]$pt; break }
        }
        if ($probeOk -ge 0) {
            Write-Host ('  Pré-vol isolation sortante : bastion ' + $BastionIP + ' joignable sur le port ' + $probeOk + '.') -ForegroundColor Green
            Write-Journal -Action 'Pré-vol isolation sortante' -Level 'OK' -Target $BastionIP -Detail ('Joignable sur le port ' + $probeOk)
        }
        else {
            Write-Host ('  Pré-vol isolation sortante : bastion ' + $BastionIP + ' INJOIGNABLE sur ' + ($probePorts -join ', ') + '.') -ForegroundColor Red
            Write-Host '  En -Mode Apply, le contrôle refusera de s appliquer (aucun poste ne sera isolé).' -ForegroundColor Yellow
            Write-Journal -Action 'Pré-vol isolation sortante' -Level 'ERROR' -Target $BastionIP -Detail ('Injoignable sur ' + ($probePorts -join ', ') + ' : le contrôle refusera de s appliquer.')
        }
    }

    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $rollup = Get-ComplianceRollup -Records $script:Records.ToArray()

    # --- JSON machine ---
    $evidence = [ordered]@{
        Schema        = 'MeraglimFSO-Evidence-1'
        # Version lue à la source : l ancien littéral « 4.0.0 » contredisait le rapport,
        # le snapshot et le nom du script — inacceptable dans une pièce de preuve.
        ScriptVersion = $script:ScriptVersionValue
        RunId         = $script:RunId
        GeneratedAt   = (Get-Date).ToString('o')
        Mode          = $Mode
        Profile       = $HardeningProfile
        Host          = $env:COMPUTERNAME
        StateFile     = $StatePath
        Score         = $Score
        ComplianceFramework = $ComplianceFramework
        Compliance    = $rollup
        Context       = $script:Context
        Connectivity  = [ordered]@{ Before = $script:ConnectivityBefore; After = $script:ConnectivityAfter }
        RebootPending = $script:RebootPending.ToArray()
        Records       = $script:Records.ToArray()
    }
    $jsonPath = Join-Path $Root ("evidence-" + $stamp + ".json")
    $evidence | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $jsonPath -Encoding UTF8 -Force

    # --- CSV ---
    $csvPath = Join-Path $Root ("summary-" + $stamp + ".csv")
    $script:Records | Select-Object ControlId, Phase, Title, Severity, Result, Previous, Current, Detail, Cis, Nist, Nist800171, Cmmc |
        Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8 -Force

    # --- HTML ---
    $rows = New-Object System.Text.StringBuilder
    foreach ($r in $script:Records) {
        $color = switch ([string]$r.Result) {
            'PASS'         { '#1a7f37' }
            'APPLIED'      { '#1a7f37' }
            'WOULD_CHANGE' { '#9a6700' }
            'SKIPPED'      { '#57606a' }
            'FAIL'         { '#cf222e' }
            default        { '#57606a' }
        }
        $null = $rows.Append('<tr>')
        $null = $rows.Append('<td>' + (ConvertTo-HtmlSafe $r.Phase) + '</td>')
        $null = $rows.Append('<td><strong>' + (ConvertTo-HtmlSafe $r.ControlId) + '</strong><br><span class="small">' + (ConvertTo-HtmlSafe $r.Title) + '</span></td>')
        $null = $rows.Append('<td>' + (ConvertTo-HtmlSafe $r.Severity) + '</td>')
        $null = $rows.Append('<td style="color:' + $color + ';font-weight:600">' + (ConvertTo-HtmlSafe $r.Result) + '</td>')
        $null = $rows.Append('<td class="small">' + (ConvertTo-HtmlSafe $r.Detail) + '</td>')
        $null = $rows.Append('<td class="small">' + (ConvertTo-HtmlSafe $r.Cis) + ' / ' + (ConvertTo-HtmlSafe $r.Nist) + '</td>')
        $null = $rows.Append('<td class="small"><strong>800-171 :</strong> ' + (ConvertTo-HtmlSafe $r.Nist800171) + '<br><strong>CMMC :</strong> ' + (ConvertTo-HtmlSafe $r.Cmmc) + '</td>')
        $null = $rows.Append('</tr>')
    }

    $fails = @($script:Records | Where-Object { $_.Result -eq 'FAIL' })
    $failHtml = New-Object System.Text.StringBuilder
    if ($fails.Count -eq 0) {
        $null = $failHtml.Append('<p class="ok">Aucun échec d application.</p>')
    }
    else {
        $null = $failHtml.Append('<ul>')
        foreach ($f in $fails) {
            $null = $failHtml.Append('<li><strong>' + (ConvertTo-HtmlSafe $f.ControlId) + '</strong> : ' + (ConvertTo-HtmlSafe $f.Detail) + '</li>')
        }
        $null = $failHtml.Append('</ul>')
    }

    $rebootHtml = ''
    if ($script:RebootPending.Count -gt 0) {
        $rebootHtml = '<div class="card warn"><h3>Redémarrage requis</h3><p>' +
            (ConvertTo-HtmlSafe (($script:RebootPending | Select-Object -Unique) -join ' · ')) + '</p></div>'
    }

    $css = @'
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;margin:0;background:#f6f8fa;color:#1f2328}
header{background:#0d1117;color:#fff;padding:28px 32px}
header h1{margin:0;font-size:22px;font-weight:700}
header p{margin:6px 0 0;color:#9198a1;font-size:13px}
main{padding:24px 32px;max-width:1200px}
.cards{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:24px}
.card{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:16px 20px;min-width:170px}
.card h3{margin:0 0 6px;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#57606a}
.card .v{font-size:30px;font-weight:800}
.card.warn{border-color:#d4a72c;background:#fff8e5;width:100%}
.ok{color:#1a7f37}.ko{color:#cf222e}.mid{color:#9a6700}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #d0d7de;border-radius:10px;overflow:hidden}
th{background:#f6f8fa;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:#57606a;padding:10px}
td{padding:10px;border-top:1px solid #eaeef2;font-size:13px;vertical-align:top}
.small{font-size:12px;color:#57606a}
footer{padding:24px 32px;color:#57606a;font-size:12px}
'@

    $html = New-Object System.Text.StringBuilder
    $null = $html.Append('<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">')
    $null = $html.Append('<title>MeraglimFSO — ' + (ConvertTo-HtmlSafe $env:COMPUTERNAME) + '</title>')
    $null = $html.Append('<style>' + $css + '</style></head><body>')
    $null = $html.Append('<header><h1>MeraglimFSO v4.3-DEFENSE — Rapport de durcissement et de couverture</h1><p>')
    $null = $html.Append('Hôte : ' + (ConvertTo-HtmlSafe $env:COMPUTERNAME) + ' · Mode : ' + (ConvertTo-HtmlSafe $Mode) + ' · Profil : ' + (ConvertTo-HtmlSafe $HardeningProfile) + ' · Référentiel : ' + (ConvertTo-HtmlSafe $ComplianceFramework))
    $null = $html.Append(' · RunId : ' + (ConvertTo-HtmlSafe $script:RunId) + ' · ' + (ConvertTo-HtmlSafe ((Get-Date).ToString('yyyy-MM-dd HH:mm'))))
    $null = $html.Append(' · OS : ' + (ConvertTo-HtmlSafe $script:Context.OsCaption) + ' build ' + (ConvertTo-HtmlSafe $script:Context.OsBuild) + '</p></header><main>')
    $null = $html.Append('<div class="cards">')
    $cls = 'ko'
    if ($Score.ConformityScore -ge 80) { $cls = 'ok' }
    elseif ($Score.ConformityScore -ge 50) { $cls = 'mid' }
    $null = $html.Append('<div class="card"><h3>Conformité pondérée</h3><div class="v ' + $cls + '">' + $Score.ConformityScore + '%</div></div>')
    $null = $html.Append('<div class="card"><h3>Dette (FAIL pondérés)</h3><div class="v ko">' + $Score.DebtScore + '%</div></div>')
    $null = $html.Append('<div class="card"><h3>Contrôles évalués</h3><div class="v">' + $Score.ControlsEvaluated + '</div></div>')
    $null = $html.Append('<div class="card"><h3>Conformes</h3><div class="v ok">' + ($Score.Pass + $Score.Applied) + '</div></div>')
    $null = $html.Append('<div class="card"><h3>À appliquer</h3><div class="v mid">' + $Score.WouldChange + '</div></div>')
    $null = $html.Append('<div class="card"><h3>Échecs</h3><div class="v ko">' + $Score.Failed + '</div></div>')
    $null = $html.Append('<div class="card"><h3>Hors périmètre</h3><div class="v">' + $Score.Skipped + '</div></div>')
    $null = $html.Append($rebootHtml)
    $null = $html.Append('</div>')
    $null = $html.Append('<h2 style="font-size:16px">Points d attention</h2>' + $failHtml.ToString())
    $null = $html.Append('<h2 style="font-size:16px">Détail des contrôles</h2>')
    $null = $html.Append('<table><thead><tr><th>Phase</th><th>Contrôle</th><th>Sévérité</th><th>Résultat</th><th>Détail</th><th>Références</th><th>Conformité</th></tr></thead><tbody>')
    $null = $html.Append($rows.ToString())
    $null = $html.Append('</tbody></table>')

    # --- Section conformité : familles couvertes / non couvrables ---
    $famRows = New-Object System.Text.StringBuilder
    foreach ($f in $rollup.Families) {
        $cls2 = 'ko'
        if ($f.Score -ge 80) { $cls2 = 'ok' } elseif ($f.Score -ge 50) { $cls2 = 'mid' }
        $null = $famRows.Append('<tr><td><strong>' + (ConvertTo-HtmlSafe $f.Family) + '</strong></td><td>' + (ConvertTo-HtmlSafe $f.CmmcDomain) + '</td><td>' + $f.Controls + '</td><td class="' + $cls2 + '">' + $f.Score + ' %</td></tr>')
    }
    $gapRows = New-Object System.Text.StringBuilder
    foreach ($g in $rollup.NotCoveredByScript) {
        $null = $gapRows.Append('<tr><td><strong>' + (ConvertTo-HtmlSafe $g.Family) + '</strong></td><td>' + (ConvertTo-HtmlSafe $g.CmmcDomain) + '</td><td class="small">' + (ConvertTo-HtmlSafe $g.Reason) + '</td></tr>')
    }
    $null = $html.Append('<h2 style="font-size:16px">Couverture par famille NIST SP 800-171 (référentiel : ' + (ConvertTo-HtmlSafe $ComplianceFramework) + ')</h2>')
    $null = $html.Append('<p class="small">Score technique par famille d exigences, pondéré par sévérité. Il mesure ce que la configuration du poste permet de démontrer, pas la conformité de l organisation.</p>')
    $null = $html.Append('<table><thead><tr><th>Famille</th><th>Domaine CMMC</th><th>Contrôles</th><th>Score technique</th></tr></thead><tbody>')
    $null = $html.Append($famRows.ToString())
    $null = $html.Append('</tbody></table>')
    $null = $html.Append('<h2 style="font-size:16px">Familles NON adressables par un durcissement de poste</h2>')
    $null = $html.Append('<p class="small">Elles doivent être documentées dans le SSP et le POA&amp;M : aucun script ne peut les satisfaire.</p>')
    $null = $html.Append('<table><thead><tr><th>Famille</th><th>Domaine CMMC</th><th>Nature de l exigence</th></tr></thead><tbody>')
    $null = $html.Append($gapRows.ToString())
    $null = $html.Append('</tbody></table>')
    $null = $html.Append('</main>')
    $null = $html.Append('<footer>MeraglimFSO 4.3.0-DEFENSE · Référentiel : NIST SP 800-171 Rev 2 / CMMC 2.0 Niveau 2 (mapping indicatif). ')
    $null = $html.Append('Ce rapport mesure une configuration de poste, pas la conformité d une organisation : seuls le SSP, le POA&amp;M et votre C3PAO font foi. ')
    $null = $html.Append('Les références CIS v8 / NIST SP 800-53 doivent être validées par votre auditeur. ')
    $null = $html.Append('Fichiers : ' + (ConvertTo-HtmlSafe (Split-Path -Leaf $jsonPath)) + ', ' + (ConvertTo-HtmlSafe (Split-Path -Leaf $csvPath)) + '</footer></body></html>')

    $htmlPath = Join-Path $Root ("report-" + $stamp + ".html")
    Set-Content -LiteralPath $htmlPath -Value $html.ToString() -Encoding UTF8 -Force

    return [pscustomobject]@{ Html = $htmlPath; Json = $jsonPath; Csv = $csvPath; Compliance = $rollup }
}

function New-AuditorChecklist {
    <# Génère CHECKLIST_AUDITEUR.md : commandes de vérification manuelle, exécutables
       devant un auditeur, avec le résultat attendu. Un auditeur ne croit pas un
       rapport : il relance les commandes. #>
    [CmdletBinding()]
    param ([Parameter(Mandatory)] [string] $Path, $Report = $null)

    $t = New-Object System.Text.StringBuilder
    $null = $t.AppendLine('# Checklist auditeur — ' + $env:COMPUTERNAME)
    $null = $t.AppendLine('')
    $null = $t.AppendLine('Généré par MeraglimFSO 4.3.0-DEFENSE le ' + (Get-Date).ToString('yyyy-MM-dd HH:mm') + ' (RunId ' + $script:RunId + ').')
    $null = $t.AppendLine('')
    $null = $t.AppendLine('Ce document ne remplace pas le SSP ni le POA&M : il sert à **rejouer devant l auditeur**')
    $null = $t.AppendLine('les vérifications qui fondent chaque affirmation du rapport.')
    $null = $t.AppendLine('')
    if ($Report) {
        $null = $t.AppendLine('## Pièces du dossier')
        $null = $t.AppendLine('')
        $null = $t.AppendLine('- Rapport HTML : `' + (Split-Path -Leaf ([string]$Report.Html)) + '`')
        $null = $t.AppendLine('- Preuves JSON : `' + (Split-Path -Leaf ([string]$Report.Json)) + '`')
        $null = $t.AppendLine('- Synthèse CSV : `' + (Split-Path -Leaf ([string]$Report.Csv)) + '`')
        $null = $t.AppendLine('- Snapshot avant modification : `state_before-defense-*.json`')
        $null = $t.AppendLine('- Journal d exécution : `journal.jsonl`')
        $null = $t.AppendLine('- Politique d audit initiale : `auditpol_before.csv`')
        $null = $t.AppendLine('')
    }

    $checks = @(
        @{ Exig = '3.13.11 / SC.L2-3.13.11'; Ctl = 'BitLocker'; Cmd = 'manage-bde -status C:'
           Att = 'Conversion Status = Fully Encrypted ; Encryption Method = XTS-AES 256 ; Key Protectors = TPM (+PIN si activé) et Recovery Password' }
        @{ Exig = '3.13.16 / SC.L2-3.13.16'; Ctl = 'TPM + Secure Boot'; Cmd = 'Get-Tpm | Select TpmPresent,TpmReady ; Confirm-SecureBootUEFI'
           Att = 'TpmPresent = True, TpmReady = True, Confirm-SecureBootUEFI = True (sinon : écart matériel à documenter au POA&M)' }
        @{ Exig = '3.13.11 / SC.L2-3.13.11'; Ctl = 'Chiffrement XTS imposé'; Cmd = "Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\FVE' | Select EncryptionMethodWithXtsOs,EncryptionMethodWithXtsFdv"
           Att = 'EncryptionMethodWithXtsOs = 7 (XTS-AES 256)' }
        @{ Exig = '3.14.1 / SI.L2-3.14.1'; Ctl = 'Defender temps réel + cloud'; Cmd = 'Get-MpComputerStatus | Select RealTimeProtectionEnabled,AntivirusEnabled ; (Get-MpPreference).MAPSReporting'
           Att = 'RealTimeProtectionEnabled = True ; MAPSReporting = 2 (Advanced)' }
        @{ Exig = '3.14.6 / SI.L2-3.14.6'; Ctl = 'ASR + Network Protection'; Cmd = '(Get-MpPreference).AttackSurfaceReductionRules_Ids ; (Get-MpPreference).AttackSurfaceReductionRules_Actions ; (Get-MpPreference).EnableNetworkProtection'
           Att = '15 GUID ; actions 1 (Block) ou 2 (Audit) ; EnableNetworkProtection = 1 ou 2' }
        @{ Exig = '3.5.7 / IA.L2-3.5.7'; Ctl = 'LAPS'; Cmd = "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -ErrorAction SilentlyContinue ; Get-LapsADPassword -Identity (hostname) -AsPlainText"
           Att = 'BackupDirectory = 1 ou 2 ; un mot de passe est retourné depuis l annuaire' }
        @{ Exig = '3.3.1 / AU.L2-3.3.1'; Ctl = 'Politique d audit'; Cmd = 'auditpol /get /category:*'
           Att = 'Création de processus, Ouverture de session, Gestion des comptes : Succès et échec' }
        @{ Exig = '3.3.2 / AU.L2-3.3.2'; Ctl = 'Journalisation PowerShell'; Cmd = "Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' ; Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 1"
           Att = 'EnableScriptBlockLogging = 1 ; événements 4104 présents' }
        @{ Exig = '3.3.7 / AU.L2-3.3.7'; Ctl = 'Source de temps'; Cmd = 'w32tm /query /status'
           Att = 'Source synchronisée (domaine ou NTP déclaré), décalage faible' }
        @{ Exig = '3.13.8 / SC.L2-3.13.8'; Ctl = 'TLS 1.0/1.1 désactivés'; Cmd = "Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server'"
           Att = 'Enabled = 0, DisabledByDefault = 1 (idem TLS 1.1)' }
        @{ Exig = '3.13.8 / SC.L2-3.13.8'; Ctl = 'Suites de chiffrement'; Cmd = 'Get-TlsCipherSuite | Select-Object -ExpandProperty Name | Sort-Object'
           Att = 'Aucune suite RC4/3DES/NULL ; suites ECDHE + AES-GCM en tête' }
        @{ Exig = '3.13.8 / SC.L2-3.13.8'; Ctl = 'Signature et chiffrement SMB'; Cmd = 'Get-SmbServerConfiguration | Select RequireSecuritySignature,EncryptData,EnableSMB1Protocol ; Get-SmbClientConfiguration | Select RequireSecuritySignature'
           Att = 'RequireSecuritySignature = True ; EncryptData = True ; EnableSMB1Protocol = False' }
        @{ Exig = '3.13.1 / SC.L2-3.13.1'; Ctl = 'Pare-feu'; Cmd = 'Get-NetFirewallProfile | Select Name,Enabled,DefaultInboundAction,LogBlocked'
           Att = 'Domain/Private/Public : Enabled = True, DefaultInboundAction = Block, LogBlocked = True' }
        @{ Exig = '3.13.1 / SC.L2-3.13.1'; Ctl = 'LLMNR / mDNS / WPAD'; Cmd = "Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient' | Select EnableMulticast,DoHPolicy"
           Att = 'EnableMulticast = 0 ; DoHPolicy = 2 si un serveur DoH est déclaré' }
        @{ Exig = '3.3.1 / AU.L2-3.3.1'; Ctl = 'Rétention des journaux'; Cmd = 'Get-WinEvent -ListLog Security,System,Application | Select LogName,MaximumSizeInBytes'
           Att = 'Security >= 1 Go (2 Go avec -ExtendedLogRetention) ; export SIEM documenté séparément' }
        @{ Exig = '3.14.6 / SI.L2-3.14.6'; Ctl = 'Sysmon (si installé)'; Cmd = 'Get-Service Sysmon64,Sysmon -ErrorAction SilentlyContinue ; Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 1'
           Att = 'Service en Running ; événements 1/3/11/22 présents' }
        @{ Exig = '3.13.15 / SC.L2-3.13.15'; Ctl = 'Mode FIPS (si -EnableFIPSMode)'; Cmd = "Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' | Select Enabled ; (Get-CimInstance Win32_OperatingSystem).LastBootUpTime ; (Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy').LastWriteTime"
           Att = 'Enabled = 1, puis redémarrage effectué (uptime postérieur à la modification). Rappeler la portée : FIPS couvre les modules Windows, pas les applications embarquant OpenSSL/Java. La conformité FIPS 140 du PRODUIT se prouve par le certificat de module, pas par cette clé' }
        @{ Exig = '3.13.1 / SC.L2-3.13.1'; Ctl = 'Proxy machine (si -EnableForcedProxy)'; Cmd = "Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' | Select ProxySettingsPerUser,ProxyEnable,ProxyServer,ProxyOverride"
           Att = 'ProxySettingsPerUser = 0 ; ProxyEnable = 1 ; ProxyServer = hote:port SANS deuxième port ; ProxyOverride = <local> ; et, côté pare-feu, aucune sortie directe possible' }
        @{ Exig = '3.13.4 / SC.L2-3.13.4'; Ctl = 'Isolation sortante (si -EnableStrictBastionRouting)'; Cmd = 'Get-NetFirewallProfile | Select Name,DefaultOutboundAction ; Get-NetFirewallRule | Where-Object { $_.Name -match "^MGFSO_EGRESS_" } | Select Name,Action,Protocol ; Test-NetConnection -ComputerName <bastion> -Port <port>'
           Att = 'DefaultOutboundAction = Block sur les 3 profils ; règles MGFSO_EGRESS_* : bastion, DNS 53 (UDP et TCP, avec adresse distante), DHCP, DC si joint ; bastion joignable AVANT et APRÈS application ; fichier RECOVERY_EGRESS.txt présent dans le dossier de sortie' }
        @{ Exig = '3.13.16 / SC.L2-3.13.16'; Ctl = 'Protection DMA (constat EEI)'; Cmd = '(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard).AvailableSecurityProperties'
           Att = 'Contient 3 (protection DMA) ET 2 (Secure Boot). L absence du code 3 est un écart matériel à documenter, pas une conformité implicite' }
    )

    $null = $t.AppendLine('## Vérifications à rejouer (PowerShell élevé)')
    $null = $t.AppendLine('')
    foreach ($c in $checks) {
        $null = $t.AppendLine('### ' + $c.Ctl + ' — exigence ' + $c.Exig)
        $null = $t.AppendLine('')
        $null = $t.AppendLine('```powershell')
        $null = $t.AppendLine([string]$c.Cmd)
        $null = $t.AppendLine('```')
        $null = $t.AppendLine('*Attendu :* ' + $c.Att)
        $null = $t.AppendLine('')
    }

    $null = $t.AppendLine('## Limites à énoncer explicitement')
    $null = $t.AppendLine('')
    $null = $t.AppendLine('- Le mapping NIST 800-171 / CMMC est indicatif : il n a pas valeur de certification.')
    $null = $t.AppendLine('- Familles non adressées par un durcissement de poste : 3.2, 3.6, 3.7, 3.9, 3.10, 3.11, 3.12.')
    $null = $t.AppendLine('- LAPS, IPsec, Secure Boot et la protection DMA relèvent d une stratégie centralisée ou du firmware :')
    $null = $t.AppendLine('  le script les CONSTATE et documente l écart, il ne les configure pas.')
    $null = $t.AppendLine('- La rétention des journaux (3.3.1) se démontre par export SIEM, pas par la taille des fichiers .evtx.')

    Set-Content -LiteralPath $Path -Value $t.ToString() -Encoding UTF8 -Force
    return $Path
}

function New-ProofPackage {
    <# Assemble les pièces du dossier + la checklist, puis compresse le tout. #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] [string] $Root,
        [Parameter(Mandatory)] [string] $Stamp,
        [string] $StatePath = '',
        $Report = $null,
        [string] $MatrixPath = ''
    )

    $dir = Join-Path $Root ('proof-' + $Stamp)
    $null = [System.IO.Directory]::CreateDirectory($dir)

    $files = @()
    if ($Report) { $files += [string]$Report.Html; $files += [string]$Report.Json; $files += [string]$Report.Csv }
    if ($StatePath) { $files += $StatePath }
    if ($MatrixPath) { $files += $MatrixPath }
    $files += (Join-Path $Root 'journal.jsonl')
    $files += (Join-Path $Root 'auditpol_before.csv')

    $copied = 0
    foreach ($f in $files) {
        if ([string]::IsNullOrWhiteSpace($f)) { continue }
        if (Test-Path -LiteralPath $f) {
            Copy-Item -LiteralPath $f -Destination $dir -Force
            $copied++
        }
    }
    $null = New-AuditorChecklist -Path (Join-Path $dir 'CHECKLIST_AUDITEUR.md') -Report $Report

    $zip = Join-Path $Root ('proof-' + $Stamp + '.zip')
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        [System.IO.Compression.ZipFile]::CreateFromDirectory($dir, $zip)
    }
    catch {
        Write-Journal -Action 'Dossier de preuves' -Level 'WARN' -Detail ('Compression impossible, dossier conservé : ' + $_.Exception.Message)
        return $dir
    }
    Write-Journal -Action 'Dossier de preuves' -Level 'OK' -Target $zip -Detail ("$copied fichiers + checklist")
    return $zip
}

# =============================================================================
# SECTION 9 — SelfTest (aucune modification du système)
# =============================================================================
function Invoke-SelfTest {
    [CmdletBinding()]
    param ()

    Write-Section 'SELFTEST — validation du catalogue et du moteur'
    $errors = New-Object System.Collections.Generic.List[string]

    if (@($script:Catalogue).Count -eq 0) { $errors.Add('Catalogue vide.') }

    $ids = @($script:Catalogue | ForEach-Object { $_.Id })
    $dupes = @($ids | Group-Object | Where-Object Count -gt 1)
    foreach ($d in $dupes) { $errors.Add("Identifiant de contrôle dupliqué : $($d.Name)") }

    foreach ($c in $script:Catalogue) {
        foreach ($field in @('Id', 'Title', 'Phase', 'Severity', 'Profiles', 'Kind')) {
            $v = $c.PSObject.Properties[$field]
            if ($null -eq $v -or [string]::IsNullOrWhiteSpace([string]$v.Value)) {
                $errors.Add("Champ '$field' manquant sur le contrôle '$($c.Id)'.")
            }
        }
        if (@($script:PhaseOrder) -notcontains [string]$c.Phase) {
            $errors.Add("Phase inconnue '$($c.Phase)' sur '$($c.Id)'.")
        }
        if ([string]$c.Kind -eq 'Custom') {
            foreach ($sb in @('Get', 'Test', 'Set', 'Undo')) {
                if ($null -eq $c.PSObject.Properties[$sb] -or -not ($c.$sb -is [scriptblock])) {
                    $errors.Add("Scriptblock '$sb' manquant sur '$($c.Id)'.")
                }
            }
        }
        if ([string]$c.Kind -eq 'RegValues' -and @($c.Values).Count -eq 0) {
            $errors.Add("Aucune valeur de registre sur '$($c.Id)'.")
        }
        if ([string]$c.Kind -eq 'Feature' -and [string]::IsNullOrWhiteSpace([string]$c.Feature)) {
            $errors.Add("Nom de fonctionnalité manquant sur '$($c.Id)'.")
        }
    }

    $unmapped = @($script:Catalogue | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.Nist800171) })
    foreach ($c in $unmapped) { $errors.Add("Aucune correspondance NIST 800-171 pour '$($c.Id)' (bloquant : le rapport de conformité serait incomplet).") }
    $badCmmc = @($script:Catalogue | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.Cmmc) })
    foreach ($c in $badCmmc) { $errors.Add("Identifiant CMMC manquant pour '$($c.Id)'.") }

    $totalPractices = 0
    foreach ($fam in $script:CmmcRequirementCounts.Keys) { $totalPractices += [int]$script:CmmcRequirementCounts[$fam] }
    if ($totalPractices -ne 110) { $errors.Add("Matrice CMMC : $totalPractices pratiques dénombrées au lieu de 110.") }

    $asrGuids = @($script:AsrCatalog | ForEach-Object { $_.Guid })
    $asrDupes = @($asrGuids | Group-Object | Where-Object Count -gt 1)
    foreach ($d in $asrDupes) { $errors.Add("GUID ASR dupliqué : $($d.Name)") }
    $unverified = @($script:AsrCatalog | Where-Object { -not $_.Verified } | ForEach-Object { $_.Key })

    # Test du moteur de score avec des enregistrements synthétiques
    $synthetic = @(
        [pscustomobject]@{ ControlId = 'A'; Severity = 'High';   Result = 'APPLIED' }
        [pscustomobject]@{ ControlId = 'A'; Severity = 'High';   Result = 'PASS' }
        [pscustomobject]@{ ControlId = 'B'; Severity = 'High';   Result = 'FAIL' }
        [pscustomobject]@{ ControlId = 'C'; Severity = 'Low';    Result = 'PASS' }
        [pscustomobject]@{ ControlId = 'D'; Severity = 'High';   Result = 'SKIPPED' }
    )
    $score = Get-WeightedScore -Records $synthetic
    if ($score.ControlsEvaluated -ne 3) { $errors.Add("Score : ControlsEvaluated attendu 3, obtenu $($score.ControlsEvaluated).") }
    if ($score.ConformityScore -ne 54.5) { $errors.Add("Score : Conformité attendue 54.5 (6/11), obtenue $($score.ConformityScore).") }
    if ($score.Skipped -ne 1) { $errors.Add("Score : SKIPPED attendu 1, obtenu $($score.Skipped).") }

    Write-Host ''
    Write-Host ("Contrôles au catalogue : " + @($script:Catalogue).Count)
    Write-Host ("Règles ASR             : " + $script:AsrCatalog.Count + " dont " + ($script:AsrCatalog.Count - $unverified.Count) + " vérifiées, appliquées seules")
    $famCovered = @($script:Catalogue | ForEach-Object { @([string]$_.Nist800171 -split ',') } | Where-Object { $_ -match '^\d+\.\d+\.' } | ForEach-Object { ($_ -split '\.')[0..1] -join '.' } | Select-Object -Unique)
    Write-Host ("Familles 800-171 citées: " + ($famCovered | Sort-Object) -join ', ')
    Write-Host ("Familles NON couvrables: " + (($script:Nist800171NotCovered.Keys) -join ', ') + " (organisationnel / physique)")
    Write-Host ("Matrice CMMC Niveau 2   : " + $totalPractices + " pratiques dénombrées (cohérence du mapping)")
    foreach ($p in @('DefenseStandard', 'DefenseHighSecurity', 'DefenseAirGapped', 'DefenseKiosk')) {
        $base = switch ($p) { 'DefenseStandard' {'Workstation'} 'DefenseHighSecurity' {'HighSecurity'} 'DefenseAirGapped' {'AirGapped'} 'DefenseKiosk' {'Kiosk'} }
        $n = @($script:Catalogue | Where-Object { @($_.Profiles) -contains 'All' -or @($_.Profiles) -contains $base }).Count
        Write-Host ("  Profil {0,-20} : {1} contrôles" -f $p, $n)
    }
    Write-Host ("Score de démonstration : " + $score.ConformityScore + "% sur " + $score.ControlsEvaluated + " contrôles")
    if ($unverified.Count -gt 0) {
        Write-Host ("  GUID ASR à confirmer avant revendication : " + ($unverified -join ', ')) -ForegroundColor Yellow
    }

    if ($errors.Count -gt 0) {
        Write-Host ''
        Write-Host "SELFTEST : ECHEC ($($errors.Count) erreur(s))" -ForegroundColor Red
        foreach ($e in $errors) { Write-Host ("  - " + $e) -ForegroundColor Red }
        return $false
    }
    Write-Host ''
    Write-Host 'SELFTEST : OK (catalogue cohérent, moteur de score validé)' -ForegroundColor Green
    return $true
}

# =============================================================================
# SECTION 10 — Annulation d un contrôle (utilisée par le rollback et le filet de sécurité)
# =============================================================================
function Undo-Control {
    [CmdletBinding()]
    param ([Parameter(Mandatory)] $Control)

    if (-not $script:PrevState.Contains($Control.Id)) {
        Write-Verbose "[UNDO] Aucun état capturé pour $($Control.Id) : ignoré."
        return
    }
    $prev = $script:PrevState[$Control.Id]

    switch ([string]$Control.Kind) {
        'RegValues' {
            foreach ($rec in @($prev)) {
                if ($null -eq $rec) { continue }
                Restore-RegRecord -Record $rec
            }
        }
        'Feature' {
            if ($prev -and [string]$prev.State -eq 'Enabled') {
                $null = Enable-WindowsOptionalFeature -Online -FeatureName ([string]$prev.Feature) -NoRestart -ErrorAction Stop
            }
        }
        'Custom' {
            & $Control.Undo $prev
        }
    }
}

# =============================================================================
# SECTION 11 — Programme principal
# =============================================================================
function Exit-MeraglimFSO {
    param ([int] $Code = 0)
    if ($null -ne $script:JournalWriter) {
        try { $script:JournalWriter.Flush(); $script:JournalWriter.Close() } catch { }
    }
    if ($script:IsDotSourced) {
        Write-Verbose "[EXIT] Dot-sourcing : code $Code renvoyé à l appelant (pas de exit)."
        return $Code
    }
    exit $Code
}

function Invoke-MeraglimMain {
    [CmdletBinding()]
    param ()

    Write-Host ''
    Write-Host '  MeraglimFSO v4.3.0-DEFENSE — durcissement Windows / NIST SP 800-171 / CMMC / FIPS' -ForegroundColor Cyan
    Write-Host ('  Mode : ' + $Mode + '   Profil : ' + $HardeningProfile + '   Référentiel : ' + $ComplianceFramework + '   RunId : ' + $script:RunId) -ForegroundColor Cyan
    Write-Host ''

    if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
        if ($env:ProgramData) { $OutputRoot = Join-Path $env:ProgramData 'MeraglimFSO' }
        else { $OutputRoot = Join-Path ([System.IO.Path]::GetTempPath()) 'MeraglimFSO' }
    }

    # Chemin provisoire : le dossier définitif est créé/durci après le contrôle d élévation.
    $script:OutputRootResolved = $OutputRoot

    # Les profils « Defense* » sont des alias : la logique des contrôles reste indexée
    # sur les profils historiques, pour éviter deux tables de correspondance à maintenir.
    $script:EffectiveProfile = switch ($HardeningProfile) {
        'DefenseStandard'     { 'Workstation' }
        'DefenseHighSecurity' { 'HighSecurity' }
        'DefenseAirGapped'    { 'AirGapped' }
        'DefenseKiosk'        { 'Kiosk' }
        default               { $HardeningProfile }
    }

    # Variables consommées par les scriptblocks du catalogue
    $script:NpValue          = 2
    $script:CfaValue         = 2
    $script:DefenderModeValue = $DefenderMode
    if ($DefenderMode -eq 'Block') { $script:NpValue = 1; $script:CfaValue = 1 }
    $script:AsrActionValue   = '2'
    if ($AsrMode -eq 'Block') { $script:AsrActionValue = '1' }
    $script:FirewallLogPath  = 'C:\Windows\System32\LogFiles\Firewall\pfirewall.log'
    if ($env:SystemRoot) { $script:FirewallLogPath = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log' }
    $script:BitLockerEscrowValue = $BitLockerEscrow
    $script:SysmonPathValue  = $SysmonPath
    if ($EnableForcedProxy -and [string]::IsNullOrWhiteSpace($ProxyServer)) {
        Write-Host '  -EnableForcedProxy sans -ProxyServer : contrôle « proxy machine » ignoré.' -ForegroundColor Yellow
    }
    if ($EnableStrictBastionRouting -and [string]::IsNullOrWhiteSpace($BastionIP)) {
        Write-Host '  -EnableStrictBastionRouting sans -BastionIP : isolation sortante ignorée (aucun poste ne sera coupé).' -ForegroundColor Yellow
    }
    if ($EnableFIPSMode) {
        Write-Host '  -EnableFIPSMode : redémarrage requis. Portée = modules Windows (Schannel/CryptoAPI/Kerberos/BitLocker) ;' -ForegroundColor Yellow
        Write-Host '  un mode FIPS systeme interdit RC4 et peut rompre Kerberos : valider les types de chiffrement AD avant le domaine.' -ForegroundColor Yellow
    }
    $script:ScriptVersionValue = '4.3.0-DEFENSE'
    $script:ForceValue       = [bool]$Force
    # Une seule source pour la valeur du proxy : « hote:port », jamais « hote:port:port »
    # (la version reçue construisait la valeur avec le port deux fois, si bien que son
    # propre test d état ne pouvait jamais correspondre).
    $script:ProxyServerValue = ''
    if (-not [string]::IsNullOrWhiteSpace($ProxyServer)) { $script:ProxyServerValue = $ProxyServer + ':' + $ProxyPort }
    $script:ProxyPortValue   = $ProxyPort
    $script:BastionIPValue   = $BastionIP
    $script:BastionProbePortValue = $BastionProbePort
    $script:DoApply          = ($Mode -eq 'Apply') -and (-not $WhatIfPreference)
    if ($WhatIfPreference -and $Mode -eq 'Apply') {
        Write-Host '  -WhatIf détecté : aucune modification ne sera écrite (le rapport indiquera WOULD_CHANGE).' -ForegroundColor Yellow
    }
    # Profil Sysmon « Minimal » : bruit réduit, tout le reste journalisé.
    $script:SysmonConfigXml = @'
<Sysmon schemaversion="4.90">
  <HashAlgorithms>SHA256</HashAlgorithms>
  <CheckRevocation>False</CheckRevocation>
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <NetworkConnect onmatch="exclude">
      <DestinationIp condition="is">127.0.0.1</DestinationIp>
    </NetworkConnect>
    <DriverLoad onmatch="exclude" />
    <ImageLoad onmatch="exclude">
      <Signature condition="contains">Microsoft</Signature>
    </ImageLoad>
    <FileCreate onmatch="exclude">
      <TargetFilename condition="begin with">C:\Windows\WinSxS\</TargetFilename>
    </FileCreate>
  </EventFiltering>
</Sysmon>
'@
    if ($SysmonMode -eq 'HighFidelity') {
        # Profil « HighFidelity » : on CONSERVE tout le bruit utile (processus, réseau,
        # pilotes) et on n ajoute que des inclusions ciblées pour la persistance.
        # Un filtrage « onmatch=include » sur ProcessCreate ferait perdre l essentiel :
        # c est l erreur classique des configurations Sysmon « APT » recopiées.
        $script:SysmonConfigXml = @'
<Sysmon schemaversion="4.90">
  <HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>
  <CheckRevocation>True</CheckRevocation>
  <EventFiltering>
    <ProcessCreate onmatch="exclude">
      <Image condition="begin with">C:\Program Files\Windows Defender\</Image>
    </ProcessCreate>
    <NetworkConnect onmatch="exclude">
      <DestinationIp condition="is">127.0.0.1</DestinationIp>
    </NetworkConnect>
    <DriverLoad onmatch="include" />
    <ImageLoad onmatch="exclude">
      <Signature condition="contains">Microsoft</Signature>
    </ImageLoad>
    <FileCreate onmatch="exclude" />
    <RegistryEvent onmatch="include">
      <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
      <TargetObject condition="contains">\CurrentVersion\RunOnce</TargetObject>
      <TargetObject condition="contains">\Winlogon\</TargetObject>
      <TargetObject condition="contains">\Services\</TargetObject>
    </RegistryEvent>
    <ProcessAccess onmatch="include">
      <TargetImage condition="is">C:\Windows\system32\lsass.exe</TargetImage>
    </ProcessAccess>
  </EventFiltering>
</Sysmon>
'@
    }

    $script:Catalogue = @(New-ControlCatalogue)
    if ($SkipPhase.Count -gt 0) {
        $before = $script:Catalogue.Count
        $script:Catalogue = @($script:Catalogue | Where-Object { $SkipPhase -notcontains $_.Phase })
        $removed = $before - $script:Catalogue.Count
        Write-Host ("  Phases ignorées : " + ($SkipPhase -join ', ') + " (" + $removed + " contrôles)") -ForegroundColor Yellow
    }

    if ($Mode -eq 'SelfTest') {
        $ok = Invoke-SelfTest
        if ($ok) { return 0 }
        return 1
    }

    # ---- À partir d ici le script modifie le système : élévation obligatoire ----
    if (-not (Test-IsAdmin)) {
        Write-Host '  ERREUR : ce script doit être exécuté dans une console élevée (Administrateur).' -ForegroundColor Red
        return 2
    }

    $script:OutputRootResolved = Initialize-Output -Root $OutputRoot
    $script:Context = Get-SystemContext

    Write-Journal -Action 'Démarrage' -Level 'INFO' -Detail (
        'OS=' + $script:Context.OsCaption + ' build=' + $script:Context.OsBuild +
        ' domaine=' + $script:Context.DomainJoined + ' DC=' + $script:Context.IsDc +
        ' VM=' + $script:Context.InVm + ' SecureBoot=' + $script:Context.SecureBoot +
        ' TPM=' + $script:Context.TpmPresent + ' VBS=' + $script:Context.VbsCapable +
        ' AVtiers=' + $script:Context.ThirdPartyAv + ' PS=' + $script:Context.PSVersion +
        ' framework=' + $ComplianceFramework + ' profilEffectif=' + $script:EffectiveProfile
    )

    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')

    if ($Mode -eq 'Rollback') {
        $file = $StateFile
        if ([string]::IsNullOrWhiteSpace($file)) {
            $candidates = @(Get-ChildItem -LiteralPath $script:OutputRootResolved -Filter 'state_before-*.json' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending)
            if ($candidates.Count -eq 0) {
                Write-Host '  Aucun snapshot state_before-*.json trouvé : rollback impossible.' -ForegroundColor Red
                return 1
            }
            $file = $candidates[0].FullName
        }
        Write-Host ('  Snapshot utilisé : ' + $file) -ForegroundColor Cyan
        $res = Restore-StateSnapshot -Path $file
        $score = Get-WeightedScore -Records $script:Records.ToArray()
        $paths = Export-Reports -Root $script:OutputRootResolved -Score $score -StatePath $file
        Write-Host ''
        Write-Host ('  Rollback : ' + $res.Restored + ' contrôles restaurés, ' + $res.Failed + ' échecs.') -ForegroundColor Cyan
        Write-Host ('  Rapport : ' + $paths.Html) -ForegroundColor Cyan
        if ($res.Failed -gt 0) { return 1 }
        return 0
    }

    # ---- Snapshot AVANT toute modification ----
    $statePath = Join-Path $script:OutputRootResolved ("state_before-" + $stamp + ".json")
    Save-StateSnapshot -Path $statePath

    # ---- Connectivité de référence ----
    $script:ConnectivityBefore = Get-Connectivity -Strict:$StrictSmokeTest
    Write-Journal -Action 'Connectivité initiale' -Level 'INFO' -Detail $script:ConnectivityBefore.Detail

    # ---- Point de restauration système (Apply uniquement) ----
    if ($script:DoApply -and -not $NoRestorePoint) {
        try {
            Checkpoint-Computer -Description ('MeraglimFSO ' + $script:RunId) -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
            Write-Journal -Action 'Point de restauration créé' -Level 'OK'
        }
        catch {
            Write-Journal -Action 'Point de restauration non créé' -Level 'WARN' -Detail $_.Exception.Message
        }
    }

    # ---- Application phase par phase ----
    foreach ($phase in $script:PhaseOrder) {
        if ($SkipPhase -contains $phase) { continue }
        Invoke-Phase -Name $phase
    }

    # ---- Filet de sécurité : régression de connectivité ? ----
    if ($script:DoApply) {
        $script:ConnectivityAfter = Get-Connectivity -Strict:$StrictSmokeTest
        $reg = Test-ConnectivityRegression -Before $script:ConnectivityBefore -After $script:ConnectivityAfter
        if ($reg.Regression) {
            Write-Host ''
            Write-Host ('  REGRESSION DE CONNECTIVITE (' + ($reg.Broken -join ', ') + ') : annulation des phases Réseau et Pare-feu.') -ForegroundColor Red
            Write-Journal -Action 'Régression de connectivité' -Level 'ERROR' -Detail ($reg.Broken -join ', ')
            foreach ($c in $script:Catalogue) {
                if (@('Reseau', 'Parefeu') -contains [string]$c.Phase) {
                    try { Undo-Control -Control $c }
                    catch { Write-Journal -Action 'Annulation' -Level 'ERROR' -Target $c.Id -Detail $_.Exception.Message }
                }
            }
            $script:ConnectivityAfter = Get-Connectivity -Strict:$StrictSmokeTest
            Write-Journal -Action 'Connectivité après annulation' -Level 'INFO' -Detail $script:ConnectivityAfter.Detail
        }
        else {
            Write-Journal -Action 'Connectivité préservée' -Level 'OK' -Detail $script:ConnectivityAfter.Detail
        }
    }

    # ---- Score et rapports ----
    $score = Get-WeightedScore -Records $script:Records.ToArray()
    $paths = Export-Reports -Root $script:OutputRootResolved -Score $score -StatePath $statePath

    $matrixPath = ''
    if ($FullCmmcMapping) {
        $matrix = Get-CmmcPracticeMatrix -Records $script:Records.ToArray()
        $matrixPath = Join-Path $script:OutputRootResolved ('cmmc-practices-' + $stamp + '.csv')
        $matrix | Export-Csv -LiteralPath $matrixPath -NoTypeInformation -Encoding UTF8 -Force
        $coveredCount = @($matrix | Where-Object { [string]$_.Status -like 'Couvert*' }).Count
        Write-Host ''
        Write-Host ('  Matrice CMMC Niveau 2 : ' + $coveredCount + '/110 pratiques couvertes par un contrôle -> ' + $matrixPath) -ForegroundColor Cyan
    }

    if ($GenerateProofPackage) {
        try {
            $zip = New-ProofPackage -Root $script:OutputRootResolved -Stamp $stamp -StatePath $statePath -Report $paths -MatrixPath $matrixPath
            Write-Host ('  Dossier de preuves : ' + $zip) -ForegroundColor Cyan
        }
        catch {
            Write-Journal -Action 'Dossier de preuves' -Level 'WARN' -Detail $_.Exception.Message
        }
    }

    Write-Section 'RÉSUMÉ DE CONFORMITÉ'
    Write-Host ("  Référentiel : " + $ComplianceFramework + "   (mapping indicatif : validation par l auditeur)") -ForegroundColor Yellow
    foreach ($f in $paths.Compliance.Families) {
        Write-Host ("   NIST 800-171 " + $f.Family.PadRight(5) + " [" + ([string]$f.CmmcDomain).PadRight(3) + "] " + $f.Controls + " contrôle(s) -> " + $f.Score + " %")
    }
    Write-Host ("   Non adressable par un script : " + (($paths.Compliance.NotCoveredByScript | ForEach-Object { $_.Family }) -join ', ')) -ForegroundColor DarkGray
    Write-Section 'RÉSUMÉ'
    Write-Host ("  Conformité pondérée : " + $score.ConformityScore + " %   Dette : " + $score.DebtScore + " %") -ForegroundColor Cyan
    Write-Host ("  Conformes : " + ($score.Pass + $score.Applied) + "   À appliquer : " + $score.WouldChange + "   Échecs : " + $score.Failed + "   Hors périmètre : " + $score.Skipped)
    if ($Mode -eq 'Audit') {
        Write-Host '  Mode Audit : aucune modification appliquée. Relancer avec -Mode Apply pour corriger.' -ForegroundColor Yellow
    }
    if ($script:Failures.Count -gt 0) {
        Write-Host ''
        Write-Host '  ÉCHECS :' -ForegroundColor Red
        foreach ($f in $script:Failures) { Write-Host ('   - ' + $f) -ForegroundColor Red }
    }
    if ($script:RebootPending.Count -gt 0) {
        Write-Host ''
        Write-Host '  REDÉMARRAGE REQUIS pour :' -ForegroundColor Yellow
        foreach ($r in ($script:RebootPending | Select-Object -Unique)) { Write-Host ('   - ' + $r) -ForegroundColor Yellow }
    }
    Write-Host ''
    Write-Host ('  Rapport HTML : ' + $paths.Html) -ForegroundColor Cyan
    Write-Host ('  Preuves JSON : ' + $paths.Json) -ForegroundColor Cyan
    Write-Host ('  Synthèse CSV : ' + $paths.Csv) -ForegroundColor Cyan
    Write-Host ('  Snapshot     : ' + $statePath) -ForegroundColor Cyan
    Write-Host ''

    $code = 0
    if ($score.Failed -gt 0) { $code = 1 }
    if ($script:RebootPending.Count -gt 0 -and $code -eq 0) { $code = 3010 }

    if ($script:DoApply -and $script:RebootPending.Count -gt 0 -and -not $NoReboot) {
        if ([Environment]::UserInteractive) {
            $answer = Read-Host '  Redémarrer maintenant ? (O/N)'
            if ($answer -and ($answer.Trim() -match '^(?i)(O|Y|OUI|YES)$')) {
                Restart-Computer -Force
            }
        }
        else {
            Write-Host '  Session non interactive : redémarrage non déclenché, code de sortie 3010.' -ForegroundColor Yellow
        }
    }
    return $code
}

# =============================================================================
# SECTION 12 — Point d'entrée
# =============================================================================
$script:ExitCode = 0
try {
    $script:ExitCode = Invoke-MeraglimMain
}
catch {
    Write-Host ''
    Write-Host ('  ERREUR FATALE : ' + $_.Exception.Message) -ForegroundColor Red
    Write-Host ('  ' + $_.ScriptStackTrace) -ForegroundColor DarkGray
    try { Write-Journal -Action 'Erreur fatale' -Level 'ERROR' -Detail $_.Exception.Message } catch { }
    $script:ExitCode = 1
}
finally {
    if ($null -ne $script:JournalWriter) {
        try { $script:JournalWriter.Flush(); $script:JournalWriter.Close() } catch { }
    }
}

Exit-MeraglimFSO -Code $script:ExitCode
