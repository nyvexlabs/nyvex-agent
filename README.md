# Agent Nyvex

Agent de sécurité de [Nyvex](https://app.nyvexlabs.fr) pour Windows 10/11 et Linux. Il envoie régulièrement un bilan de sécurité de l'ordinateur à ton espace Nyvex.

- **Lecture seule par défaut** : l'agent ne modifie rien et n'exécute aucune commande reçue du serveur.
- **Corrections en un clic (facultatif)** : à activer toi-même. L'agent n'accepte alors que quelques corrections d'un catalogue fermé (pare-feu, mises à jour…), écrites dans ce dépôt. Le serveur n'envoie qu'un nom de correction, jamais une commande.
- **Code ouvert** : tout ce que fait l'agent est lisible dans `nyvex_agent.ps1` (Windows) et `nyvex_agent.py` (Linux).

## Pourquoi ce dépôt

L'agent s'exécute en administrateur sur ton ordinateur. Il est donc publié ici, **en dehors du serveur Nyvex**, avec ses empreintes SHA-256. Les commandes d'installation téléchargent une version figée par son identifiant de commit (`4ecc7b8`), qui ne peut plus être modifiée, et **refusent de l'installer si l'empreinte ne correspond pas**. Si une commande affichée ailleurs donne une autre empreinte ou une autre adresse que celles de cette page, ne l'exécute pas.

## Empreintes SHA-256 — version v1.2

| Fichier | SHA-256 |
|---|---|
| `nyvex_agent.ps1` | `6d223c53a6e12a781f65273881403a33f91871a9bcf06a7d612d9acb5e7de441` |
| `nyvex_agent.py` | `48393378b8b8b9e83509944c5d9af3700afa7ad73c141112be5fc1ae66c93e0d` |

Le fichier `SHA256SUMS` contient les mêmes valeurs.

## Installation

Crée d'abord un code d'appareil dans Nyvex (**Appareils → Ajouter**). Il est valable 30 minutes.

### Windows (PowerShell en administrateur)

```powershell
iwr -UseBasicParsing https://raw.githubusercontent.com/utilisateur17/nyvex-agent/4ecc7b82dd2f4ba2b21baa0148b82e86b501b8d7/nyvex_agent.ps1 -OutFile $env:TEMP\nyvex_agent.ps1
if ((Get-FileHash $env:TEMP\nyvex_agent.ps1).Hash -ne '6D223C53A6E12A781F65273881403A33F91871A9BCF06A7D612D9ACB5E7DE441') { Remove-Item $env:TEMP\nyvex_agent.ps1; throw 'Empreinte invalide : fichier modifié, NE PAS INSTALLER.' }
cd $env:TEMP
powershell -ExecutionPolicy Bypass -File .\nyvex_agent.ps1 -Inscrire -Serveur https://app.nyvexlabs.fr -Code TON_CODE
powershell -ExecutionPolicy Bypass -File .\nyvex_agent.ps1 -UneFois
powershell -ExecutionPolicy Bypass -File .\nyvex_agent.ps1 -Installer
```

### Linux

```bash
curl -fsSLo nyvex_agent.py https://raw.githubusercontent.com/utilisateur17/nyvex-agent/4ecc7b82dd2f4ba2b21baa0148b82e86b501b8d7/nyvex_agent.py
echo "48393378b8b8b9e83509944c5d9af3700afa7ad73c141112be5fc1ae66c93e0d  nyvex_agent.py" | sha256sum -c - || { rm -f nyvex_agent.py; echo "Empreinte invalide : NE PAS INSTALLER"; }
python3 nyvex_agent.py inscrire --serveur https://app.nyvexlabs.fr --code TON_CODE
python3 nyvex_agent.py une-fois
python3 nyvex_agent.py service
```

## Vérifier un fichier à la main

- Windows : `Get-FileHash .\nyvex_agent.ps1`
- Linux : `sha256sum nyvex_agent.py`

Compare le résultat avec le tableau ci-dessus.

## Signaler un problème de sécurité

Écris à nexatek.france@gmail.com. Merci de ne pas publier la faille avant qu'elle soit corrigée.
