#!/usr/bin/env python3
"""
Agent Nyvex (Linux) : envoie régulièrement un bilan de sécurité de cet ordinateur à ton espace Nyvex.

- LECTURE SEULE par défaut : l'agent ne modifie rien et n'exécute aucune commande reçue du serveur.
- CORRECTIONS EN UN CLIC (facultatif, à activer toi-même) : « corrections --activer ». L'agent accepte alors
  quelques corrections d'un catalogue FERMÉ (pare-feu, mises à jour, fail2ban), validées par toi dans Nyvex.
  Le serveur n'envoie qu'un nom de correction : les commandes sont écrites ici, dans ce fichier, et rien d'autre
  ne peut être lancé. Les droits sont limités par sudo à ces commandes exactes.
- Aucune dépendance : Python 3.8+ suffit.

Utilisation :
  python3 nyvex_agent.py inscrire --serveur https://ton-nyvex.fr --code CODE
  python3 nyvex_agent.py lancer          # tourne en continu
  python3 nyvex_agent.py une-fois        # envoie un seul rapport
  python3 nyvex_agent.py apercu          # affiche le rapport sans l'envoyer
  python3 nyvex_agent.py service         # affiche la configuration pour le démarrage automatique
  python3 nyvex_agent.py corrections --activer      # accepte les corrections validées dans Nyvex
"""
import argparse
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

VERSION = "1.1"
CONFIG = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "nyvex-agent" / "config.json"
SECRETS = re.compile(r"(sk-[\w-]{16,}|(?i:(?:api[_-]?key|token|secret|passw(?:or)?d)\s*[=:]\s*)\S+)")


# ---------------- utilitaires ----------------
def cmd(args, timeout=60):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError):
        return ""


def sudo_cmd(args, timeout=60):
    """sudo sans mot de passe s'il est configuré pour cette commande, sinon sans sudo."""
    chemin = shutil.which(args[0])
    if chemin and shutil.which("sudo"):
        try:
            r = subprocess.run(["sudo", "-n", chemin, *args[1:]], capture_output=True, text=True, timeout=timeout)
            if r.returncode == 0:
                return r.stdout.strip(), True
        except (subprocess.TimeoutExpired, PermissionError):
            pass
    return cmd(args, timeout), False


def lire(chemin, limite=100000):
    try:
        with open(chemin, encoding="utf-8", errors="replace") as f:
            return f.read(limite)
    except OSError:
        return ""


def empreinte_fichier(chemin):
    try:
        return hashlib.sha256(Path(chemin).read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def charger_config():
    try:
        return json.loads(CONFIG.read_text())
    except (OSError, ValueError):
        return None


def sauver_config(conf):
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG.parent, 0o700)
    tmp = CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(conf, indent=1))
    os.chmod(tmp, 0o600)
    tmp.replace(CONFIG)


# ---------------- collecte ----------------
def infos_systeme():
    osr = lire("/etc/os-release")
    val = lambda cle: (re.search(rf'^{cle}="?([^"\n]*)', osr, re.M) or [None, ""])[1]
    try:
        uptime_s = float(lire("/proc/uptime").split()[0])
    except (IndexError, ValueError):
        uptime_s = 0
    return {
        "nom": socket.gethostname(),
        "os": val("PRETTY_NAME") or platform.platform(),
        "distribution": val("ID"),
        "version": val("VERSION_ID"),
        "noyau": platform.release(),
        "architecture": platform.machine(),
        "demarre_depuis_h": round(uptime_s / 3600, 1),
        "redemarrage_requis": os.path.exists("/var/run/reboot-required"),
    }


def ports_ecoute():
    sortie, complet = sudo_cmd(["ss", "-H", "-tulnp"])
    ports = []
    for ligne in sortie.splitlines():
        c = ligne.split()
        if len(c) < 5:
            continue
        adresse = c[4]
        proc = re.search(r'users:\(\("([^"]+)"', ligne)
        ports.append({"proto": c[0], "adresse": adresse,
                      "expose": not adresse.startswith(("127.", "[::1]", "localhost")),
                      "processus": proc.group(1) if proc else None})
    return {"liste": ports, "processus_complets": complet}


def connexions_sortantes():
    sortie, _ = sudo_cmd(["ss", "-H", "-tnp", "state", "established"])
    liste = []
    for ligne in sortie.splitlines():
        c = ligne.split()
        if len(c) < 4:
            continue
        distant = c[3]
        ip = distant.rsplit(":", 1)[0].strip("[]")
        if ip.startswith(("127.", "::1")):
            continue
        proc = re.search(r'users:\(\("([^"]+)"', ligne)
        liste.append({"local": c[2], "distant": distant, "processus": proc.group(1) if proc else None})
    return liste[:200]


def pare_feu():
    sortie, complet = sudo_cmd(["ufw", "status", "verbose"])
    actif_service = cmd(["systemctl", "is-active", "ufw"]) == "active"
    if complet:
        return {"outil": "ufw", "actif": "Status: active" in sortie or "État : actif" in sortie,
                "detail": sortie[:3000], "complet": True}
    nft = cmd(["systemctl", "is-active", "nftables"]) == "active"
    return {"outil": "ufw" if shutil.which("ufw") else ("nftables" if nft else "inconnu"),
            "actif": actif_service or nft, "detail": "", "complet": False}


def mises_a_jour():
    if not shutil.which("apt"):
        return {"gestionnaire": "inconnu"}
    lignes = [l for l in cmd(["apt", "list", "--upgradable"], 120).splitlines() if "/" in l]
    secu = [l.split("/")[0] for l in lignes if "-security" in l]
    return {"gestionnaire": "apt", "total": len(lignes), "securite": len(secu), "paquets_securite": secu[:50],
            "auto": cmd(["systemctl", "is-active", "unattended-upgrades"]) == "active"}


def ssh():
    conf = lire("/etc/ssh/sshd_config")
    for f in sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
        conf += "\n" + lire(f)
    reglages = {}
    for ligne in conf.splitlines():
        m = re.match(r"\s*(PermitRootLogin|PasswordAuthentication|Port|PubkeyAuthentication|MaxAuthTries)\s+(\S+)", ligne, re.I)
        if m and m.group(1).lower() not in {k.lower() for k in reglages}:
            reglages[m.group(1)] = m.group(2)        # sshd garde la première valeur rencontrée
    actif = cmd(["systemctl", "is-active", "ssh"]) == "active" or cmd(["systemctl", "is-active", "sshd"]) == "active"
    return {"actif": actif, "reglages": reglages, "fail2ban": cmd(["systemctl", "is-active", "fail2ban"]) == "active"}


def connexions_ssh(heures):
    sortie = cmd(["journalctl", "-u", "ssh", "-u", "sshd", "--since", f"-{int(heures * 3600)}s", "--no-pager", "-o", "cat"], 60)
    echecs, succes = {}, []
    for ligne in sortie.splitlines():
        m = re.search(r"(?:Failed password for (?:invalid user )?\S+|Invalid user \S+) from (\S+)", ligne)
        if m:
            echecs[m.group(1)] = echecs.get(m.group(1), 0) + 1
            continue
        m = re.search(r"Accepted \S+ for (\S+) from (\S+)", ligne)
        if m:
            succes.append(f"{m.group(1)}@{m.group(2)}")
    top = sorted(echecs.items(), key=lambda kv: -kv[1])[:10]
    return {"periode_h": heures, "echecs": sum(echecs.values()), "ip_principales": top,
            "succes": succes[-20:], "journal_lisible": bool(sortie) or cmd(["journalctl", "-n", "1", "--no-pager"]) != ""}


def comptes():
    lignes = [l.split(":") for l in lire("/etc/passwd").splitlines() if l.count(":") >= 6]
    sudo = cmd(["getent", "group", "sudo"]).split(":")[-1]
    return {
        "uid0": [c[0] for c in lignes if c[2] == "0"],
        "avec_shell": [c[0] for c in lignes if not c[6].endswith(("nologin", "false", "sync"))],
        "sudo": [x for x in sudo.split(",") if x],
    }


def persistance():
    fichiers = ["/etc/crontab", "/etc/rc.local", "/etc/ld.so.preload", *glob.glob("/etc/cron.d/*"),
                *glob.glob("/etc/systemd/system/*.service"), *glob.glob(str(Path.home() / ".config/autostart/*"))]
    empreintes = {f: empreinte_fichier(f) for f in fichiers if os.path.isfile(f)}
    services = [l.split()[0] for l in cmd(["systemctl", "list-unit-files", "--state=enabled", "--no-pager",
                                           "--plain", "--no-legend"]).splitlines() if l.strip()]
    cles = Path.home() / ".ssh/authorized_keys"
    empreintes_cles = cmd(["ssh-keygen", "-lf", str(cles)]).splitlines() if cles.exists() else []
    crontab = SECRETS.sub("[masqué]", cmd(["crontab", "-l"]))
    return {"fichiers": empreintes, "services": services, "cles_ssh": empreintes_cles,
            "crontab_utilisateur": crontab[:3000], "ld_preload": os.path.exists("/etc/ld.so.preload")}


def disques():
    liste = []
    for ligne in cmd(["df", "-hP", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs"]).splitlines()[1:]:
        c = ligne.split()
        if len(c) >= 6:
            liste.append({"point": c[5], "taille": c[1], "utilise": c[4]})
    return liste


def paquets():
    brut = cmd(["dpkg-query", "-W", "-f=${source:Package} ${source:Version}\n"], 90)
    liste = sorted(set(l for l in brut.splitlines() if l.strip()))
    return liste


def construire_rapport(conf, avec_paquets):
    rapport = {
        "agent": VERSION,
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "systeme": infos_systeme(),
        "ports": ports_ecoute(),
        "connexions": connexions_sortantes(),
        "pare_feu": pare_feu(),
        "mises_a_jour": mises_a_jour(),
        "ssh": ssh(),
        "connexions_ssh": connexions_ssh(max(1, conf.get("intervalle_min", 15) / 60) if conf else 24),
        "comptes": comptes(),
        "persistance": persistance(),
        "disques": disques(),
    }
    if avec_paquets and shutil.which("dpkg-query"):
        rapport["paquets"] = paquets()
    if conf and conf.get("corrections"):
        rapport["corrections"] = sorted(commandes_correction())
    return rapport


# ---------------- corrections (catalogue fermé) ----------------
def _ufw():
    return shutil.which("ufw") or "/usr/sbin/ufw"


def _apt():
    return shutil.which("apt-get") or "/usr/bin/apt-get"


def commandes_correction():
    """Seules commandes que l'agent accepte de lancer. Le serveur ne choisit qu'une clé de ce dictionnaire."""
    cat = {}
    if shutil.which("ufw"):
        cat["activer_parefeu"] = [[_ufw(), "allow", "OpenSSH"], [_ufw(), "--force", "enable"]]
    if shutil.which("apt-get"):
        cat["installer_maj"] = [[_apt(), "update"], [_apt(), "-y", "upgrade"]]
        cat["installer_fail2ban"] = [[_apt(), "-y", "install", "fail2ban"]]
    return cat


def regles_sudo():
    utilisateur = os.environ.get("USER") or "ton_utilisateur"
    cmds = sorted({" ".join(c) for liste in commandes_correction().values() for c in liste})
    return f"{utilisateur} ALL=(root) NOPASSWD: " + ", ".join(cmds) + "\n"


def appliquer_correction(cle):
    cat = commandes_correction()
    if cle not in cat:
        return False, "correction inconnue ou indisponible sur ce PC (refusée)"
    sorties = []
    for c in cat[cle]:
        if c[1:] == ["allow", "OpenSSH"] and not ssh()["actif"]:
            continue                       # n'ouvre SSH que s'il est utilisé (évite de se couper l'accès)
        try:
            r = subprocess.run(["sudo", "-n", *c], capture_output=True, text=True, timeout=1800,
                               stdin=subprocess.DEVNULL)
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            return False, f"{' '.join(c)} : {e.__class__.__name__}"
        sorties.append(f"$ {' '.join(c)}\n{(r.stdout + r.stderr)[-600:]}")
        if r.returncode != 0:
            if "a password is required" in r.stderr or "mot de passe est nécessaire" in r.stderr:
                return False, "droits sudo manquants : relance « corrections --activer » et suis les instructions"
            return False, "\n".join(sorties)[-1500:]
    return True, "\n".join(sorties)[-1500:]


def requete_get(url, jeton):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {jeton}", "User-Agent": f"nyvex-agent/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"le serveur a refusé ({e.code})")
    except urllib.error.URLError as e:
        raise RuntimeError(f"serveur injoignable ({e.reason})")


def traiter_corrections(conf):
    """Récupère les corrections validées dans Nyvex et applique celles du catalogue. Renvoie True si une a réussi."""
    if not conf.get("corrections"):
        return False
    actions = requete_get(f"{conf['serveur']}/api/agent/actions", conf["jeton"]).get("actions", [])
    reussie = False
    for a in actions[:3]:
        cle = str(a.get("action", ""))
        print(f"[{datetime.now():%H:%M:%S}] Correction demandée : {cle}")
        ok, sortie = appliquer_correction(cle)
        reussie |= ok
        print(f"  -> {'réussie' if ok else 'échec'}")
        try:
            requete(f"{conf['serveur']}/api/agent/actions/{int(a['id'])}", {"ok": ok, "sortie": sortie[-3500:]}, conf["jeton"])
        except (RuntimeError, KeyError, ValueError):
            pass
    return reussie


def gerer_corrections(activer):
    conf = charger_config()
    if not conf:
        sys.exit("Agent non inscrit.")
    conf["corrections"] = bool(activer)
    sauver_config(conf)
    if not activer:
        return print("Corrections désactivées : l'agent est de nouveau en lecture seule.\n"
                     "Tu peux retirer les droits : sudo rm /etc/sudoers.d/nyvex-agent")
    cat = commandes_correction()
    if not cat:
        return print("Aucune correction disponible sur ce système (ufw / apt-get introuvables).")
    regle = Path("/tmp/nyvex-agent-sudoers")
    regle.write_text(regles_sudo())
    print("Corrections activées pour : " + ", ".join(sorted(cat)))
    print("Dernière étape : autorise l'agent à lancer CES commandes exactes (et rien d'autre) :\n")
    print(f"  sudo install -m 440 -o root -g root {regle} /etc/sudoers.d/nyvex-agent && sudo visudo -cf /etc/sudoers.d/nyvex-agent\n")
    print("Contenu de la règle :\n  " + regles_sudo())
    print("Puis redémarre l'agent : systemctl --user restart nyvex-agent")


# ---------------- envoi ----------------
def requete(url, donnees, jeton=None):
    corps = json.dumps(donnees).encode()
    entetes = {"Content-Type": "application/json", "User-Agent": f"nyvex-agent/{VERSION}"}
    if jeton:
        entetes["Authorization"] = f"Bearer {jeton}"
    req = urllib.request.Request(url, data=corps, headers=entetes, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read()).get("detail", "")
        except ValueError:
            detail = ""
        raise RuntimeError(f"le serveur a refusé ({e.code}) {detail}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"serveur injoignable ({e.reason})")


def verifier_url(serveur):
    p = urlparse(serveur)
    if p.scheme == "https":
        return
    hote = p.hostname or ""
    if p.scheme == "http" and (hote in ("localhost", "127.0.0.1") or re.match(r"^(10|192\.168|172\.(1[6-9]|2\d|3[01]))\.", hote)):
        print("Attention : connexion non chiffrée (http), acceptable uniquement sur ton réseau local.")
        return
    sys.exit("Le serveur doit utiliser https:// (http n'est accepté qu'en local).")


def inscrire(serveur, code):
    serveur = serveur.rstrip("/")
    verifier_url(serveur)
    info = infos_systeme()
    rep = requete(f"{serveur}/api/agent/inscription", {"code": code.strip(), "nom": info["nom"], "os": info["os"]})
    sauver_config({"serveur": serveur, "jeton": rep["jeton"], "appareil": rep["appareil"],
                   "intervalle_min": rep.get("intervalle_min", 15), "dernier_envoi_paquets": 0})
    print(f"Appareil « {rep['nom']} » inscrit. Configuration : {CONFIG}")
    print("Étape suivante : python3 nyvex_agent.py une-fois   (puis « service » pour le démarrage automatique)")


def envoyer(conf):
    avec_paquets = time.time() - conf.get("dernier_envoi_paquets", 0) > 24 * 3600
    rapport = construire_rapport(conf, avec_paquets)
    rep = requete(f"{conf['serveur']}/api/agent/rapport", rapport, conf["jeton"])
    if avec_paquets and "paquets" in rapport:
        conf["dernier_envoi_paquets"] = time.time()
    conf["intervalle_min"] = rep.get("intervalle_min", conf.get("intervalle_min", 15))
    sauver_config(conf)
    print(f"[{datetime.now():%H:%M:%S}] Rapport envoyé. Score : {rep.get('score', '?')}/100, "
          f"nouvelles alertes : {rep.get('nouvelles_alertes', 0)}")


def lancer(conf):
    print(f"Agent Nyvex {VERSION} démarré" + (" (corrections en un clic activées)" if conf.get("corrections") else
                                              " (lecture seule)") + ". Ctrl+C pour arrêter.")
    prochain = 0
    while True:
        if time.time() >= prochain:
            try:
                envoyer(conf)
                prochain = time.time() + max(60, conf.get("intervalle_min", 15) * 60)
            except RuntimeError as e:
                print(f"[{datetime.now():%H:%M:%S}] Échec : {e}. Nouvel essai dans 5 minutes.")
                prochain = time.time() + 300
        # entre deux bilans : on vérifie chaque minute si une correction a été validée dans Nyvex
        try:
            if traiter_corrections(conf):
                time.sleep(55)              # le serveur accepte un bilan par minute au plus
                prochain = 0                 # nouveau bilan tout de suite pour confirmer la correction
                continue
        except RuntimeError:
            pass
        time.sleep(60 if conf.get("corrections") else max(1, prochain - time.time()))


def afficher_service():
    python = sys.executable
    script = Path(__file__).resolve()
    print(f"""# Démarrage automatique (service utilisateur systemd), à lancer une seule fois :
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/nyvex-agent.service << 'FIN'
[Unit]
Description=Agent Nyvex
After=network-online.target

[Service]
ExecStart={python} {script} lancer
Restart=always
RestartSec=60

[Install]
WantedBy=default.target
FIN
systemctl --user daemon-reload
systemctl --user enable --now nyvex-agent
loginctl enable-linger $USER      # pour qu'il tourne même sans session ouverte

# Suivre l'agent :   journalctl --user -u nyvex-agent -f
# L'arrêter :        systemctl --user disable --now nyvex-agent""")


def main():
    if platform.system() != "Linux":
        sys.exit("Cette version de l'agent fonctionne sous Linux uniquement.")
    p = argparse.ArgumentParser(description="Agent Nyvex (lecture seule, corrections en un clic sur option)")
    sous = p.add_subparsers(dest="action", required=True)
    i = sous.add_parser("inscrire")
    i.add_argument("--serveur", required=True)
    i.add_argument("--code", required=True)
    for nom in ("lancer", "une-fois", "apercu", "service", "desinscrire"):
        sous.add_parser(nom)
    c = sous.add_parser("corrections")
    g = c.add_mutually_exclusive_group(required=True)
    g.add_argument("--activer", action="store_true")
    g.add_argument("--desactiver", action="store_true")
    a = p.parse_args()

    if a.action == "inscrire":
        try:
            return inscrire(a.serveur, a.code)
        except RuntimeError as e:
            sys.exit(f"Échec : {e}")
    if a.action == "service":
        return afficher_service()
    if a.action == "corrections":
        return gerer_corrections(a.activer)
    if a.action == "apercu":
        return print(json.dumps(construire_rapport(charger_config() or {}, False), indent=1, ensure_ascii=False))
    conf = charger_config()
    if not conf:
        sys.exit("Agent non inscrit : python3 nyvex_agent.py inscrire --serveur URL --code CODE")
    if a.action == "desinscrire":
        CONFIG.unlink(missing_ok=True)
        return print("Configuration supprimée. Pense à retirer l'appareil dans Nyvex.")
    if a.action == "une-fois":
        try:
            return envoyer(conf)
        except RuntimeError as e:
            sys.exit(f"Échec : {e}")
    lancer(conf)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAgent arrêté.")
