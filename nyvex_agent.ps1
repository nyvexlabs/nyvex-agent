<#
  Agent Nyvex pour Windows 10 / 11 : envoie régulièrement un bilan de sécurité de ce PC à ton espace Nyvex.

  - LECTURE SEULE par défaut : l'agent ne modifie pas le système et n'exécute aucune commande reçue du serveur.
  - CORRECTIONS EN UN CLIC (facultatif) : -ActiverCorrections. L'agent accepte alors quelques corrections d'un
    catalogue FERMÉ (pare-feu, Defender, SMBv1, compte Invité, mises à jour) que tu valides dans Nyvex.
    Le serveur n'envoie qu'un nom de correction : les commandes sont écrites dans CE fichier, rien d'autre
    ne peut être lancé. -DesactiverCorrections revient à la lecture seule.
  - Rien à installer : PowerShell 5.1 (fourni avec Windows) suffit.
  - À lancer dans PowerShell EN ADMINISTRATEUR pour l'inscription et l'installation.

  Utilisation :
    .\nyvex_agent.ps1 -Inscrire -Serveur https://ton-nyvex.fr -Code CODE
    .\nyvex_agent.ps1 -UneFois        # envoie un bilan
    .\nyvex_agent.ps1 -Installer      # bilan automatique toutes les 15 min (tâche planifiée)
    .\nyvex_agent.ps1 -Apercu         # affiche le bilan sans l'envoyer
    .\nyvex_agent.ps1 -Desinstaller   # retire la tâche et la configuration
    .\nyvex_agent.ps1 -ActiverCorrections    # accepte les corrections validées dans Nyvex (vérifiées toutes les 2 min)
    .\nyvex_agent.ps1 -DesactiverCorrections # revient à la lecture seule
#>
[CmdletBinding()]
param(
  [switch]$Inscrire, [string]$Serveur, [string]$Code,
  [switch]$UneFois, [switch]$Installer, [switch]$Apercu, [switch]$Desinstaller,
  [switch]$ActiverCorrections, [switch]$DesactiverCorrections, [switch]$Corrections
)

$ErrorActionPreference = "Stop"
# PowerShell 5.1 : sans ceci, certains tableaux seraient convertis en {"value": [...], "Count": n}
if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData System.Array -ErrorAction SilentlyContinue }
$VERSION = "1.2-windows"
$DOSSIER = Join-Path $env:ProgramData "Nyvex"
$CONFIG = Join-Path $DOSSIER "config.json"
$SCRIPT_INSTALLE = Join-Path $DOSSIER "nyvex_agent.ps1"
$TACHE = "Nyvex Agent"
$TACHE_CORR = "Nyvex Corrections"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# ---------------- utilitaires ----------------
function Est-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Essayer([scriptblock]$bloc, $defaut = $null) {
  try { return & $bloc } catch { return $defaut }
}

function Empreinte([string]$texte) {
  $sha = [Security.Cryptography.SHA256]::Create()
  $octets = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($texte))
  return (($octets | ForEach-Object { $_.ToString("x2") }) -join "").Substring(0, 16)
}

function Lire-Config {
  if (Test-Path $CONFIG) { return Get-Content $CONFIG -Raw | ConvertFrom-Json }
  return $null
}

function Ecrire-Config($conf) {
  $conf | ConvertTo-Json -Depth 4 | Set-Content -Path $CONFIG -Encoding UTF8
}

function Proteger-Dossier {
  # SYSTEM et administrateurs : contrôle total (jeton, script). Utilisateurs : peuvent seulement PARCOURIR
  # le dossier (pour lire l'état affiché par l'app) — sans (OI), les fichiers comme config.json n'héritent
  # d'aucun droit « utilisateur » : le jeton reste secret.
  New-Item -ItemType Directory -Force -Path $DOSSIER | Out-Null
  # Le dossier (et tout ce qu'il contient) doit APPARTENIR aux Administrateurs : si un utilisateur standard
  # l'avait créé avant l'installation, il en resterait propriétaire et pourrait se redonner l'écriture,
  # puis remplacer le script exécuté en SYSTEM (élévation de privilèges).
  & icacls.exe $DOSSIER /setowner "*S-1-5-32-544" /T /C | Out-Null
  & icacls.exe $DOSSIER /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(CI)(RX)" | Out-Null
  # les fichiers déjà présents perdent leurs droits explicites et reprennent ceux du dossier
  if (Get-ChildItem -Force $DOSSIER) { & icacls.exe (Join-Path $DOSSIER "*") /reset /T /C | Out-Null }
}

function Ecrire-Etat($conf, $rep) {
  # État NON secret (score, alertes, adresse du serveur) que l'app de la barre des tâches peut lire.
  $chemin = Join-Path $DOSSIER "etat.json"
  $etat = [ordered]@{
    date = (Get-Date).ToUniversalTime().ToString("o")
    score = $rep.score
    nouvelles_alertes = [int]$rep.nouvelles_alertes
    serveur = $conf.serveur
    en_ligne = $true
  }
  $etat | ConvertTo-Json | Set-Content -Path $chemin -Encoding UTF8
  Essayer { & icacls.exe $chemin /grant:r "*S-1-5-32-545:(R)" | Out-Null }   # lecture par les utilisateurs
}

function Nom-Processus($id) {
  if (-not $id) { return $null }
  return Essayer { (Get-Process -Id $id -ErrorAction Stop).ProcessName }
}

function Valeur-Registre($chemin, $nom) {
  return Essayer { (Get-ItemProperty -Path $chemin -Name $nom -ErrorAction Stop).$nom }
}

# ---------------- collecte ----------------
function Infos-Systeme {
  $os = Get-CimInstance Win32_OperatingSystem
  $redemarrage = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or
                 (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
  return [ordered]@{
    nom = $env:COMPUTERNAME
    os = "$($os.Caption) (build $($os.BuildNumber))"
    distribution = "windows"
    version = $os.Version
    noyau = "$($os.Version)"
    architecture = $os.OSArchitecture
    demarre_depuis_h = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    redemarrage_requis = [bool]$redemarrage
  }
}

function Ports-Ecoute {
  $liste = @()
  foreach ($c in (Essayer { Get-NetTCPConnection -State Listen } @())) {
    $local = "$($c.LocalAddress):$($c.LocalPort)"
    $liste += [ordered]@{ proto = "tcp"; adresse = $local
      expose = -not ($c.LocalAddress -in @("127.0.0.1", "::1"))
      processus = Nom-Processus $c.OwningProcess }
  }
  return [ordered]@{ liste = @($liste | Sort-Object { $_.adresse } -Unique | Select-Object -First 200); processus_complets = (Est-Admin) }
}

function Connexions-Sortantes {
  $liste = @()
  foreach ($c in (Essayer { Get-NetTCPConnection -State Established } @())) {
    if ($c.RemoteAddress -in @("127.0.0.1", "::1")) { continue }
    $liste += [ordered]@{ local = "$($c.LocalAddress):$($c.LocalPort)"
      distant = "$($c.RemoteAddress):$($c.RemotePort)"; processus = Nom-Processus $c.OwningProcess }
  }
  return , @($liste | Select-Object -First 200)
}

function Pare-Feu {
  $profils = @(Essayer { Get-NetFirewallProfile } @())
  $etat = ($profils | ForEach-Object { "$($_.Name) : $(if ($_.Enabled) { 'actif' } else { 'INACTIF' })" }) -join ", "
  $inactifs = @($profils | Where-Object { -not $_.Enabled })
  return [ordered]@{ outil = "Pare-feu Windows"; actif = ($profils.Count -gt 0 -and $inactifs.Count -eq 0)
    detail = $etat; complet = $true }
}

function Antivirus {
  $defender = Essayer { Get-MpComputerStatus }
  $tiers = @()
  foreach ($p in (Essayer { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct } @())) {
    if ($p.displayName -match "Defender") { continue }
    $tiers += [ordered]@{ nom = $p.displayName; actif = [bool]($p.productState -band 0x1000)
      a_jour = -not [bool]($p.productState -band 0x10) }
  }
  return [ordered]@{
    defender_actif = [bool]($defender -and $defender.AntivirusEnabled)
    temps_reel = [bool]($defender -and $defender.RealTimeProtectionEnabled)
    signatures_age_j = $(if ($defender) { $defender.AntivirusSignatureAge } else { $null })
    anti_falsification = [bool]($defender -and $defender.IsTamperProtected)
    tiers = @($tiers)
  }
}

function Mises-A-Jour($conf) {
  $derniere = Essayer { Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1 }
  $jours = $(if ($derniere) { [int]((Get-Date) - $derniere.InstalledOn).TotalDays } else { $null })
  $auto_bloque = (Valeur-Registre "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" "NoAutoUpdate") -eq 1
  $r = [ordered]@{ gestionnaire = "windows_update"; derniere_installation_j = $jours; auto = -not $auto_bloque
    total = $null; securite = 0; paquets_securite = @() }
  # la recherche Windows Update est lente : une fois par jour, résultat gardé entre deux bilans
  $cache = $(if ($conf -and $conf.maj_cache) { $conf.maj_cache } else { $null })
  $vieux = (-not $cache) -or ((Get-Date) - [datetime]$cache.date).TotalHours -gt 24
  if ($vieux) {
    $cache = Essayer {
      $recherche = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
      $res = $recherche.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
      $secu = @()
      foreach ($u in $res.Updates) {
        $categories = ($u.Categories | ForEach-Object { $_.Name }) -join " "
        if ($u.MsrcSeverity -or $categories -match "Security|Sécurité|Definition") { $secu += $u.Title }
      }
      [ordered]@{ date = (Get-Date).ToString("o"); total = $res.Updates.Count; securite = @($secu) }
    }
    if ($cache -and $conf) { $conf | Add-Member -NotePropertyName maj_cache -NotePropertyValue $cache -Force }
  }
  if ($cache) {
    $r.total = $cache.total
    $r.securite = @($cache.securite).Count
    $r.paquets_securite = @($cache.securite | Select-Object -First 30)
  }
  return $r
}

function Ssh {
  $service = Essayer { Get-Service sshd }
  $reglages = [ordered]@{}
  $fichier = Join-Path $env:ProgramData "ssh\sshd_config"
  if (Test-Path $fichier) {
    foreach ($l in (Get-Content $fichier)) {
      if ($l -match "^\s*(PermitRootLogin|PasswordAuthentication|Port|PubkeyAuthentication|MaxAuthTries)\s+(\S+)" -and
          -not $reglages.Contains($Matches[1])) { $reglages[$Matches[1]] = $Matches[2] }
    }
  }
  return [ordered]@{ actif = [bool]($service -and $service.Status -eq "Running"); reglages = $reglages; fail2ban = $false }
}

function Connexions-Windows($minutes) {
  $depuis = (Get-Date).AddMinutes(-$minutes)
  $lisible = $true
  $echecs = @{}; $total = 0; $succes = @()
  try {
    foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625; StartTime = $depuis } -MaxEvents 1000 -ErrorAction Stop)) {
      $ip = [string]$e.Properties[19].Value
      if (-not $ip -or $ip -eq "-") { $ip = "local" }
      $echecs[$ip] = 1 + [int]$echecs[$ip]; $total++
    }
  } catch {
    if ($_.Exception.Message -notmatch "No events|Aucun événement") { $lisible = $false }
  }
  try {
    foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4624; StartTime = $depuis } -MaxEvents 500 -ErrorAction Stop)) {
      if ([int]$e.Properties[8].Value -eq 10) { $succes += "$($e.Properties[5].Value)@$($e.Properties[18].Value) (bureau à distance)" }
    }
  } catch { }
  $top = @($echecs.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { , @($_.Key, $_.Value) })
  return [ordered]@{ periode_h = [math]::Round($minutes / 60, 2); echecs = $total; ip_principales = $top
    succes = @($succes | Select-Object -Last 20); journal_lisible = $lisible }
}

function Comptes {
  $actifs = @(Essayer { Get-LocalUser | Where-Object { $_.Enabled } | ForEach-Object { $_.Name } } @())
  $admins = Essayer { @(Get-LocalGroupMember -SID "S-1-5-32-544" | ForEach-Object { $_.Name }) }
  if ($null -eq $admins) {
    # contournement d'un bogue connu de Get-LocalGroupMember (comptes supprimés encore membres)
    $nom = (New-Object Security.Principal.SecurityIdentifier("S-1-5-32-544")).Translate([Security.Principal.NTAccount]).Value.Split("\")[-1]
    $admins = @(([ADSI]"WinNT://$env:COMPUTERNAME/$nom,group").psbase.Invoke("Members") |
      ForEach-Object { $_.GetType().InvokeMember("Name", "GetProperty", $null, $_, $null) })
  }
  $invite = Essayer { [bool](Get-LocalUser | Where-Object { $_.SID -like "*-501" -and $_.Enabled }) } $false
  return [ordered]@{ uid0 = @(); avec_shell = $actifs; sudo = @($admins); invite_actif = $invite }
}

function Persistance {
  $fichiers = [ordered]@{}
  # Clés « Run » de la machine (HKLM) et de chaque utilisateur réel (HKU\S-1-5-21-…) : le résultat est le même
  # que l'agent tourne en SYSTEM (tâche planifiée) ou sous ton compte (-UneFois). HKCU seul dépendait du compte.
  $cles = @(@{ etiquette = "HKLM"; chemin = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" },
            @{ etiquette = "HKLM"; chemin = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" },
            @{ etiquette = "HKLM"; chemin = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" })
  foreach ($h in @(Essayer { Get-ChildItem -Path "Registry::HKEY_USERS" | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } } @())) {
    foreach ($sous in @("Run", "RunOnce")) {
      $cles += @{ etiquette = "HKCU"; chemin = "Registry::HKEY_USERS\$($h.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\$sous" }
    }
  }
  foreach ($cle in $cles) {
    $valeurs = Essayer { Get-ItemProperty -Path $cle.chemin }
    if (-not $valeurs) { continue }
    foreach ($p in $valeurs.PSObject.Properties) {
      if ($p.Name -like "PS*") { continue }
      $fichiers["Démarrage:$($cle.etiquette)\$($p.Name)"] = Empreinte ([string]$p.Value)
    }
  }
  # Dossiers Démarrage : celui commun à tous + celui de chaque profil utilisateur réel.
  # Un dossier absent est ignoré (avant : chemin vide => listait le dossier courant, C:\Windows\System32 en SYSTEM).
  $dossiers = @([Environment]::GetFolderPath("CommonStartup"))
  $dossiers += @(Essayer { Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and $_.LocalPath } |
    ForEach-Object { Join-Path $_.LocalPath "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" } } @())
  foreach ($d in ($dossiers | Where-Object { $_ } | Sort-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
    foreach ($f in (Essayer { Get-ChildItem -LiteralPath $d -File -Force | Where-Object { $_.Name -ne "desktop.ini" } } @())) {
      $fichiers["Dossier démarrage:$($f.Name)"] = Empreinte "$($f.Length)-$($f.LastWriteTimeUtc.Ticks)"
    }
  }
  $taches = @(Essayer { Get-ScheduledTask | Where-Object { $_.TaskPath -notlike "\Microsoft\*" -and $_.State -ne "Disabled" } |
    ForEach-Object { "Tâche:$($_.TaskPath)$($_.TaskName)" } } @())
  $services = @(Essayer { Get-CimInstance Win32_Service -Filter "StartMode='Auto'" |
    Where-Object { $_.PathName -and $_.PathName -notmatch "\\Windows\\(system32|SysWOW64|servicing|Microsoft.NET)\\" } |
    ForEach-Object { "Service:$($_.Name)" } } @())
  $cles_ssh = @()
  foreach ($f in @((Join-Path $env:ProgramData "ssh\administrators_authorized_keys"), (Join-Path $env:USERPROFILE ".ssh\authorized_keys"))) {
    if (Test-Path $f) { $cles_ssh += @(Get-Content $f | Where-Object { $_.Trim() } | ForEach-Object { "clé " + (Empreinte $_) }) }
  }
  return [ordered]@{ fichiers = $fichiers; services = @($taches + $services | Sort-Object -Unique)
    cles_ssh = $cles_ssh; crontab_utilisateur = ""; ld_preload = $false }
}

function Processus-Suspects {
  # Détecteur, pas antivirus : deux techniques classiques de malware repérées sans base de signatures.
  # 1. un exécutable se fait passer pour un processus système (même nom, mauvais dossier).
  # 2. un exécutable non signé tourne depuis un dossier temporaire ou de téléchargement.
  # Un doute se lève avec l'outil de réputation de hachage (empreinte_fichier / verifier_empreinte),
  # jamais en affirmant qu'il s'agit d'un virus sur la seule foi de cette heuristique.
  $SYSTEME = @{
    "svchost.exe" = "\\Windows\\(System32|SysWOW64)\\"; "lsass.exe" = "\\Windows\\System32\\"
    "winlogon.exe" = "\\Windows\\System32\\"; "csrss.exe" = "\\Windows\\System32\\"
    "smss.exe" = "\\Windows\\System32\\"; "services.exe" = "\\Windows\\System32\\"
    "wininit.exe" = "\\Windows\\System32\\"; "explorer.exe" = "^[A-Za-z]:\\Windows\\explorer\.exe$"
    "spoolsv.exe" = "\\Windows\\System32\\"; "taskhostw.exe" = "\\Windows\\System32\\"
  }
  $DOSSIERS_RISQUE = "\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|\\Downloads\\"
  $suspects = @()
  foreach ($p in (Essayer { Get-CimInstance Win32_Process } @())) {
    $chemin = $p.ExecutablePath
    if (-not $chemin) { continue }
    $raison = $null
    $motif = $SYSTEME[$p.Name.ToLower()]
    if ($motif -and $chemin -notmatch $motif) {
      $raison = "se fait passer pour « $($p.Name) », un processus système, hors de son dossier normal"
    } elseif ($chemin -match $DOSSIERS_RISQUE) {
      $signe = Essayer { (Get-AuthenticodeSignature -LiteralPath $chemin -ErrorAction Stop).Status }
      if ($signe -ne "Valid") { $raison = "exécutable non signé lancé depuis un dossier temporaire ou de téléchargement" }
    }
    if ($raison) {
      $suspects += [ordered]@{
        nom = $p.Name; chemin = $chemin; pid = [int]$p.ProcessId; raison = $raison
        sha256 = (Essayer { (Get-FileHash -LiteralPath $chemin -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() })
      }
    }
  }
  return , @($suspects | Sort-Object chemin -Unique | Select-Object -First 25)
}

function Protections {
  $bitlocker = Essayer { $v = Get-BitLockerVolume -MountPoint $env:SystemDrive; [string]$v.ProtectionStatus }
  $rdp = (Valeur-Registre "HKLM:\System\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections") -eq 0
  $nla = (Valeur-Registre "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication") -eq 1
  $smb1 = Essayer { [bool](Get-SmbServerConfiguration).EnableSMB1Protocol }
  $uac = (Valeur-Registre "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA") -ne 0
  return [ordered]@{ antivirus = (Antivirus); bitlocker = $bitlocker; rdp_actif = $rdp; rdp_nla = $nla
    smb1 = $smb1; uac = $uac }
}

function Disques {
  return , @(Essayer { Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Where-Object { $_.Size } | ForEach-Object {
    [ordered]@{ point = $_.DeviceID; taille = "$([math]::Round($_.Size / 1GB)) Go"
      utilise = "$([math]::Round(100 - 100 * $_.FreeSpace / $_.Size))%" } } } @())
}

function Logiciels {
  $cles = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*")
  return , @(Essayer { Get-ItemProperty -Path $cles -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -and -not $_.SystemComponent } |
    ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)".Trim() } | Sort-Object -Unique | Select-Object -First 1500 } @())
}

# Note : « return , @(...) » empêche PowerShell de transformer une liste d'un seul élément en simple objet.
function Construire-Rapport($conf) {
  $intervalle = $(if ($conf -and $conf.intervalle_min) { [int]$conf.intervalle_min } else { 15 })
  $rapport = [ordered]@{
    agent = $VERSION
    date = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss+00:00")
    systeme = (Infos-Systeme)
    ports = (Ports-Ecoute)
    connexions = (Connexions-Sortantes)
    pare_feu = (Pare-Feu)
    mises_a_jour = (Mises-A-Jour $conf)
    ssh = (Ssh)
    connexions_ssh = (Connexions-Windows ([math]::Max(60, $intervalle)))
    comptes = (Comptes)
    persistance = (Persistance)
    disques = (Disques)
    windows = (Protections)
    processus_suspects = (Processus-Suspects)
  }
  $dernier = $(if ($conf -and $conf.dernier_envoi_logiciels) { [datetime]$conf.dernier_envoi_logiciels } else { [datetime]::MinValue })
  if (((Get-Date) - $dernier).TotalHours -gt 24) { $rapport["logiciels"] = (Logiciels) }
  if ($conf -and $conf.corrections) { $rapport["corrections"] = @($CATALOGUE.Keys) }
  return $rapport
}

# ---------------- corrections (catalogue fermé) ----------------
# Seules actions que l'agent accepte. Le serveur ne choisit qu'une clé ; il ne peut rien envoyer d'autre.
$CATALOGUE = [ordered]@{
  activer_parefeu   = { Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True; "Pare-feu activé sur les 3 profils." }
  activer_antivirus = { Set-MpPreference -DisableRealtimeMonitoring $false; "Protection en temps réel de Defender réactivée." }
  maj_signatures    = { Update-MpSignature; "Signatures Defender mises à jour." }
  analyse_rapide    = { Start-MpScan -ScanType QuickScan; $m = Get-MpThreatDetection | Select-Object -First 5
                        "Analyse rapide terminée. Menaces récentes : $(@($m).Count)." }
  desactiver_smb1   = { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
                        Essayer { Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null } | Out-Null
                        "SMBv1 désactivé (redémarrage conseillé)." }
  desactiver_invite = { Get-LocalUser | Where-Object { $_.SID -like "*-501" } | Disable-LocalUser; "Compte Invité désactivé." }
  installer_maj     = { foreach ($etape in "StartScan", "StartDownload", "StartInstall") {
                          Start-Process -FilePath "$env:SystemRoot\System32\UsoClient.exe" -ArgumentList $etape -Wait -WindowStyle Hidden
                          Start-Sleep -Seconds 20 }
                        "Recherche, téléchargement et installation des mises à jour lancés (Windows Update)." }
}

function Lire-Json([string]$url, [string]$jeton) {
  $entetes = @{ "User-Agent" = "nyvex-agent/$VERSION"; "Authorization" = "Bearer $jeton" }
  return Invoke-RestMethod -Uri $url -Method Get -Headers $entetes -TimeoutSec 60
}

function Faire-Corrections {
  $conf = Lire-Config
  if (-not $conf -or -not $conf.corrections) { return }
  $rep = Lire-Json "$($conf.serveur)/api/agent/actions" $conf.jeton
  $reussie = $false
  foreach ($a in @($rep.actions) | Select-Object -First 3) {
    $cle = [string]$a.action
    if (-not $CATALOGUE.Contains($cle)) {
      $ok = $false; $sortie = "Correction inconnue : refusée par l'agent."
    } else {
      try { $sortie = (& $CATALOGUE[$cle] | Out-String).Trim(); $ok = $true }
      catch { $ok = $false; $sortie = "Échec : $($_.Exception.Message)" }
    }
    if ($ok) { $reussie = $true }
    Write-Host "[$(Get-Date -Format HH:mm:ss)] Correction $cle : $(if ($ok) { 'réussie' } else { 'échec' })"
    Essayer { Envoyer-Json "$($conf.serveur)/api/agent/actions/$([int]$a.id)" @{ ok = $ok; sortie = $sortie } $conf.jeton } | Out-Null
  }
  if ($reussie) { Start-Sleep -Seconds 55; Faire-Envoi }   # nouveau bilan pour confirmer la correction
}

function Changer-Corrections([bool]$activer) {
  if (-not (Est-Admin)) { throw "Lance PowerShell en administrateur." }
  $conf = Lire-Config
  if (-not $conf) { throw "Inscris d'abord l'appareil avec -Inscrire." }
  $conf | Add-Member -NotePropertyName corrections -NotePropertyValue $activer -Force
  Ecrire-Config $conf
  if ($activer) {
    Copy-Item -Path $PSCommandPath -Destination $SCRIPT_INSTALLE -Force
    $action = New-ScheduledTaskAction -Execute "powershell.exe" `
      -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$SCRIPT_INSTALLE`" -Corrections"
    $declencheur = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2)
    $compte = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $reglages = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
      -ExecutionTimeLimit (New-TimeSpan -Minutes 60) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TACHE_CORR -Action $action -Trigger $declencheur -Principal $compte `
      -Settings $reglages -Description "Corrections validées dans Nyvex (catalogue fermé)" -Force | Out-Null
    Write-Host ("Corrections en un clic activées : " + (@($CATALOGUE.Keys) -join ", "))
    Write-Host "Nyvex vérifie toutes les 2 minutes si tu as validé une correction. Rien ne se lance sans ton clic."
    Faire-Envoi
  } else {
    Essayer { Unregister-ScheduledTask -TaskName $TACHE_CORR -Confirm:$false } | Out-Null
    Write-Host "Corrections désactivées : l'agent est de nouveau en lecture seule."
    Faire-Envoi
  }
}

# ---------------- envoi ----------------
function Verifier-Url([string]$url) {
  $u = [Uri]$url
  if ($u.Scheme -eq "https") { return }
  if ($u.Scheme -eq "http" -and $u.Host -match "^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)") {
    Write-Warning "Connexion non chiffrée (http) : acceptable uniquement sur ton réseau local."
    return
  }
  throw "Le serveur doit utiliser https:// (http n'est accepté qu'en réseau local)."
}

function Envoyer-Json([string]$url, $donnees, [string]$jeton) {
  $corps = [Text.Encoding]::UTF8.GetBytes(($donnees | ConvertTo-Json -Depth 8 -Compress))
  $entetes = @{ "User-Agent" = "nyvex-agent/$VERSION" }
  if ($jeton) { $entetes["Authorization"] = "Bearer $jeton" }
  try {
    return Invoke-RestMethod -Uri $url -Method Post -Body $corps -ContentType "application/json; charset=utf-8" -Headers $entetes -TimeoutSec 90
  } catch {
    $detail = Essayer { ($_.ErrorDetails.Message | ConvertFrom-Json).detail } $_.Exception.Message
    throw "Le serveur a refusé : $detail"
  }
}

function Faire-Inscription {
  if (-not (Est-Admin)) { throw "Lance PowerShell en administrateur (clic droit > Exécuter en tant qu'administrateur)." }
  if (-not $Serveur -or -not $Code) { throw "Utilisation : .\nyvex_agent.ps1 -Inscrire -Serveur URL -Code CODE" }
  $base = $Serveur.TrimEnd("/")
  Verifier-Url $base
  $info = Infos-Systeme
  $rep = Envoyer-Json "$base/api/agent/inscription" @{ code = $Code.Trim(); nom = $info.nom; os = $info.os } $null
  Proteger-Dossier
  Ecrire-Config ([pscustomobject]@{ serveur = $base; jeton = $rep.jeton; appareil = $rep.appareil
    intervalle_min = $rep.intervalle_min; dernier_envoi_logiciels = $null })
  Copy-Item -Path $PSCommandPath -Destination $SCRIPT_INSTALLE -Force
  Write-Host "Appareil « $($rep.nom) » inscrit. Configuration protégée dans $DOSSIER"
  Write-Host "Étapes suivantes : .\nyvex_agent.ps1 -UneFois   puis   .\nyvex_agent.ps1 -Installer"
}

function Faire-Envoi {
  $conf = Lire-Config
  if (-not $conf) { throw "Agent non inscrit : .\nyvex_agent.ps1 -Inscrire -Serveur URL -Code CODE" }
  $rapport = Construire-Rapport $conf
  $rep = Envoyer-Json "$($conf.serveur)/api/agent/rapport" $rapport $conf.jeton
  if ($rapport.Contains("logiciels")) {
    $conf | Add-Member -NotePropertyName dernier_envoi_logiciels -NotePropertyValue (Get-Date).ToString("o") -Force
  }
  if ($rep.intervalle_min) { $conf.intervalle_min = $rep.intervalle_min }
  Ecrire-Config $conf
  Essayer { Ecrire-Etat $conf $rep } | Out-Null      # publie l'état pour l'app de la barre des tâches
  Write-Host "[$(Get-Date -Format HH:mm:ss)] Bilan envoyé. Score : $($rep.score)/100, nouvelles alertes : $($rep.nouvelles_alertes)"
}

function Faire-Installation {
  if (-not (Est-Admin)) { throw "Lance PowerShell en administrateur." }
  if (-not (Lire-Config)) { throw "Inscris d'abord l'appareil avec -Inscrire." }
  Copy-Item -Path $PSCommandPath -Destination $SCRIPT_INSTALLE -Force
  $action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$SCRIPT_INSTALLE`" -UneFois"
  $declencheur = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
  $demarrage = New-ScheduledTaskTrigger -AtStartup
  $compte = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
  $reglages = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $TACHE -Action $action -Trigger @($declencheur, $demarrage) -Principal $compte `
    -Settings $reglages -Description "Bilan de sécurité Nyvex" -Force | Out-Null
  Write-Host "Installé : un bilan sera envoyé toutes les 15 minutes, y compris après un redémarrage."
  Write-Host "Vérifier : Get-ScheduledTask -TaskName '$TACHE' | Get-ScheduledTaskInfo"
}

function Faire-Desinstallation {
  if (-not (Est-Admin)) { throw "Lance PowerShell en administrateur." }
  Essayer { Unregister-ScheduledTask -TaskName $TACHE -Confirm:$false } | Out-Null
  Essayer { Unregister-ScheduledTask -TaskName $TACHE_CORR -Confirm:$false } | Out-Null
  if (Test-Path $DOSSIER) { Remove-Item -Recurse -Force $DOSSIER }
  Write-Host "Agent retiré. Pense à retirer aussi l'appareil dans Nyvex."
}

try {
  if ($Inscrire) { Faire-Inscription }
  elseif ($UneFois) { Faire-Envoi }
  elseif ($Installer) { Faire-Installation }
  elseif ($Desinstaller) { Faire-Desinstallation }
  elseif ($ActiverCorrections) { Changer-Corrections $true }
  elseif ($DesactiverCorrections) { Changer-Corrections $false }
  elseif ($Corrections) { Faire-Corrections }
  elseif ($Apercu) { Construire-Rapport (Lire-Config) | ConvertTo-Json -Depth 8 }
  else { Get-Help $PSCommandPath -Detailed }
} catch {
  Write-Host "Échec : $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}
