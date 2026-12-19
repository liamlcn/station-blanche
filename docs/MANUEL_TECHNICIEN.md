# Manuel Station Blanche USB — Technicien Support N2

> **Public visé** : technicien support informatique N2.
> **Pré-requis** : à l'aise avec une ligne de commande Linux,
> compréhension des bases réseau (IP, VLAN, pare-feu), savoir lire un
> log et utiliser SSH.

---

## Table des matières

1. [À quoi sert cette station ?](#1-à-quoi-sert-cette-station-)
2. [Sécurité — ce qui est protégé et comment](#2-sécurité--ce-qui-est-protégé-et-comment)
3. [Architecture en un coup d'œil](#3-architecture-en-un-coup-dœil)
4. [Installation — déploiement sur un nouveau poste](#4-installation--déploiement-sur-un-nouveau-poste)
5. [Utilisation au quotidien](#5-utilisation-au-quotidien)
6. [Maintenance](#6-maintenance)
7. [Dépannage](#7-dépannage)
8. [Annexes — commandes utiles](#8-annexes--commandes-utiles)

---

## 1. À quoi sert cette station ?

La **Station Blanche** est un poste informatique dédié, posé en libre
accès à proximité de l'accueil ou d'une zone de passage. Sa mission
unique : **analyser les clés USB que les utilisateurs ramènent de chez
eux ou se font prêter, AVANT qu'ils ne les branchent sur leur poste de
travail**.

### Le scénario type

1. Un utilisateur arrive avec une clé USB d'origine inconnue (ramenée
   du domicile, prêtée par un collègue d'une autre boîte, fournie par
   un fournisseur, etc.).
2. Il branche la clé sur la station blanche.
3. La station détecte automatiquement la clé et lance l'analyse
   antivirus + analyse heuristique YARA.
4. Un écran affiche le verdict :
   - **Vert** : « Aucune menace détectée » → la clé peut être utilisée
     sur le réseau.
   - **Rouge** : « Menace détectée » → la clé NE doit PAS être
     branchée sur un poste de travail. Elle doit être apportée au
     service informatique.
5. L'utilisateur retire sa clé. L'écran revient à l'attente.

### Ce que la station N'EST PAS

- **Pas un antivirus pour postes** : c'est un poste dédié, pas un
  service qu'on installe sur les machines des utilisateurs.
- **Pas un outil de récupération de données** : on ne copie pas le
  contenu de la clé, on ne la « nettoie » pas. On l'analyse, point.
- **Pas un coffre-fort** : elle n'enregistre aucun fichier de la clé.
  On lit, on scanne, on rapporte. Rien d'autre.

---

## 2. Sécurité — ce qui est protégé et comment

C'est le cœur du sujet. La station est conçue selon le principe de la
**défense en profondeur** : 6 couches de protection indépendantes. Si
l'une tombe, les autres tiennent.

### Couche 1 — Le périphérique USB lui-même

**Le risque** : il existe des USB malveillants (« BadUSB ») qui ne
sont pas des clés mais qui se font passer pour autre chose — par
exemple une carte réseau qui détournerait le trafic de la station.

**Ce qui est en place** :

- Les modules noyau qui permettent à un USB de se présenter comme
  carte Ethernet (RNDIS, CDC-Ethernet, NCM, tethering iPhone) sont
  bloqués au démarrage. Même si on branche un BadUSB, il ne peut pas
  prendre la main réseau.
- La détection USB ne se déclenche **que** pour des clés contenant un
  système de fichiers reconnu (FAT, exFAT, NTFS, ext4). Une « clé »
  bidon sans FS ne fait rien.

**Fichier de config** : `/etc/modprobe.d/blacklist-usb-net.conf`

### Couche 2 — Comment la clé est montée

Quand la station détecte une clé, elle la monte avec **5 verrous
simultanés** :

| Option | Ce que ça empêche |
|---|---|
| `ro` | **Toute écriture vers la clé.** La station ne peut pas la modifier. |
| `noexec` | **Exécuter un binaire** depuis la clé. Même un `.exe` copié là ne peut pas tourner. |
| `nosuid` | Les bits *setuid* sont ignorés (impossible d'élever ses privilèges via un binaire de la clé). |
| `nodev` | Les fichiers spéciaux *device* sont ignorés. |
| `nodiratime` | Pas de mise à jour des temps d'accès (= zéro écriture en lecture). |

En clair : **la station LIT la clé, point**. Elle ne peut rien
exécuter, rien modifier, rien injecter dessus.

### Couche 3 — Le moteur de scan, lui-même confiné

ClamAV (l'antivirus) est confiné par **AppArmor** en mode « enforce ».
AppArmor est un mécanisme du noyau Linux qui limite ce qu'un programme
peut lire/écrire, même quand ce programme tourne en root.

Concrètement :

- ClamAV peut lire `/mnt/station-blanche/**` (le point de montage des
  clés USB) → c'est nécessaire pour scanner.
- ClamAV NE peut PAS lire `/etc/shadow`, `/home/`, `/root/`,
  `/var/log/` (sauf les siens), etc.
- Si un parser de ClamAV est compromis pendant l'analyse (vulnérabilité
  dans le code qui lit un format malveillant), l'attaquant ne peut pas
  exfiltrer les fichiers du système.

**Double moteur** :

- **ClamAV** = base de signatures de virus connus, mise à jour 24× par
  jour automatiquement.
- **YARA** = règles comportementales (cherche des *patterns* type
  « PowerShell qui télécharge et exécute du code », « macro Office
  auto-exécutée », etc.). Comprend une base maison + un import de
  [signature-base](https://github.com/Neo23x0/signature-base) (Florian
  Roth, référence du domaine), compilées en un seul fichier
  (`/var/lib/station-blanche/yara-rules.yarc`) et mises à jour chaque
  lundi par un timer systemd.

**Verdict honnête** : si une partie de la clé n'a pas pu être analysée
(archive protégée par mot de passe, fichier plus gros que les limites
de ClamAV, fichier illisible, règles YARA absentes), la station affiche
un écran **orange « ANALYSE INCOMPLÈTE »** et jamais « saine ». Ce
n'est pas une infection, mais la clé ne doit pas entrer sur le réseau
sans décision du support.

**Confidentialité** : tout tourne en local. **Aucun fichier n'est
jamais envoyé à VirusTotal, JoeSandbox, ou un service cloud**. C'est un
choix conscient pour respecter la confidentialité des documents
internes.

### Couche 4 — Le système, durci

| Mesure | But |
|---|---|
| IPv6 désactivé | Réduit la surface d'attaque |
| IP forwarding désactivé | La station ne route jamais rien — elle n'est pas une passerelle |
| Reverse-path filter (RPF) | Bloque les paquets d'IP source falsifiée |
| ICMP redirects refusés | Empêche un attaquant de modifier la table de routage |
| Compte utilisateur kiosque verrouillé | Pas de connexion interactive possible, même au clavier |
| Mises à jour de sécurité automatiques | Le système se patche tout seul, reboot auto à 04:00 si besoin |

**Fichiers clés** :

- `/etc/sysctl.d/90-station-blanche.conf` — durcissement noyau
- `/etc/apt/apt.conf.d/50unattended-upgrades` — auto-update Debian

### Couche 5 — Le réseau

**Pare-feu local** (`nftables`) :

```
ENTRÉE      → DROP par défaut
              ✓ SSH (port 22) depuis n'importe où, rate-limité à
                4 connexions/minute/IP pour bloquer les bruteforce
              ✓ ICMP (ping) limité

SORTIE      → DROP par défaut
              ✓ DNS (53), NTP (123) — résolution noms + horloge
              ✓ HTTP/HTTPS (80, 443) — pour apt et freshclam

FORWARD     → DROP total (jamais de routage)
```

**Recommandation périmètre (à mettre en place côté infra réseau)** :

- La station doit être sur un **VLAN dédié, isolé du LAN de production**.
- Aucune route entre ce VLAN et les serveurs/postes de l'entreprise.
- Le pare-feu d'entreprise doit n'autoriser, depuis ce VLAN, que les
  serveurs Debian (`deb.debian.org`, `security.debian.org`) et ClamAV
  (`*.clamav.net`) en sortie. Pas Internet en général.

**Mode air-gap** (option ultra-sécurisée) : la station n'a aucune
connexion. Les signatures ClamAV sont apportées par une clé USB
d'administration depuis un autre poste. Procédure dans le manuel
détaillé.

### Couche 6 — Confidentialité

- **Aucun fichier de la clé n'est jamais copié sur la station.** On lit
  le contenu pour le scanner, et c'est tout.
- **Les logs de scan** (`/var/log/station-blanche/`) contiennent
  uniquement les **chemins** des fichiers analysés et les **verdicts**,
  jamais le contenu des fichiers.
- **Le fichier d'état** (`/run/station-blanche/status`) est en mémoire
  (tmpfs). Il est **effacé à chaque reboot**.

### Risques résiduels — à connaître

Aucun système n'est parfait. Les limites à connaître :

🔴 **Vulnérabilité dans le driver de système de fichiers du noyau** :
le simple fait de monter un FS NTFS/exFAT lit le contenu en
profondeur. Un 0-day dans le driver `ntfs3` donnerait du code en
contexte noyau, ce qui contourne tout. La parade : les mises à jour
automatiques.

🟡 **Détection imparfaite** : ClamAV + YARA peuvent rater un
malware tout neuf ou une attaque ciblée. Un verdict « vert » est une
**présomption** de propreté, pas une garantie absolue.

🟡 **Comportement utilisateur** : si l'utilisateur branche sa clé
directement sur son poste « parce que c'est juste son CV », tout le
dispositif est inutile. **Former les utilisateurs et afficher la
procédure d'usage à côté de la station** est aussi important que la
technique.

### Synthèse en une image

```
              Une clé USB inconnue
                       │
              ┌────────▼────────┐
   Couche 1   │ Le poste USB    │ blacklist modules réseau-USB
              │ ne peut pas     │ udev ignore les clés sans FS
              │ se faire passer │
              │ pour autre      │
              │ chose           │
              └────────┬────────┘
                       │
              ┌────────▼────────┐
   Couche 2   │ Mount RO strict │ ro,noexec,nosuid,nodev
              └────────┬────────┘
                       │
              ┌────────▼────────┐
   Couche 3   │ ClamAV + YARA   │ AppArmor confine ClamAV à /mnt/
              │ scan 100% local │ Aucun upload cloud
              └────────┬────────┘
                       │
              ┌────────▼────────┐
   Couche 4   │ Système durci   │ Patches auto, IPv6 off, kiosk verrouillé
              └────────┬────────┘
                       │
              ┌────────▼────────┐
   Couche 5   │ Réseau filtré   │ nftables DROP-default + VLAN isolé
              └────────┬────────┘
                       │
              ┌────────▼────────┐
   Couche 6   │ Aucune fuite    │ Logs sans contenu, état volatile, mount RO
              │ de données      │
              └─────────────────┘
                       │
                  Verdict affiché
```

---

## 3. Architecture en un coup d'œil

```
┌──────────────────────────────────────────────────────────────┐
│                  Poste « Station Blanche »                   │
│                                                              │
│  Utilisateur branche une clé USB                             │
│                       │                                      │
│                       ▼                                      │
│  ┌─────────────────────────────────────────────────────┐     │
│  │ udev (déclencheur automatique au branchement)       │     │
│  └────────────────────────┬────────────────────────────┘     │
│                           │                                  │
│                           ▼                                  │
│  ┌─────────────────────────────────────────────────────┐     │
│  │ systemd service `station-blanche-scan@sdb`          │     │
│  │   1. Monte chaque partition en lecture seule        │     │
│  │   2. Lance ClamAV (clamdscan)                       │     │
│  │   3. Lance YARA                                     │     │
│  │   4. Écrit UN verdict (le pire) dans .../status     │     │
│  │   5. Attend le retrait physique                     │     │
│  └────────────────────────┬────────────────────────────┘     │
│                           │ écrit                            │
│                           ▼                                  │
│  ┌─────────────────────────────────────────────────────┐     │
│  │ /run/station-blanche/status (fichier en mémoire)    │     │
│  └────────────────────────┬────────────────────────────┘     │
│                           │ lu par                           │
│                           ▼                                  │
│  ┌─────────────────────────────────────────────────────┐     │
│  │ Interface kiosque (yad fullscreen)                  │     │
│  │   Affiche l'écran correspondant à l'état :          │     │
│  │   idle / scanning / clean / partial / infected / err│     │
│  └─────────────────────────────────────────────────────┘     │
└──────────────────────────────────────────────────────────────┘
```

### Fichiers clés à connaître

| Chemin | À quoi ça sert |
|---|---|
| `/usr/local/sbin/station-blanche-scan` | Le scanner (script bash) |
| `/usr/local/bin/station-blanche-kiosk` | L'interface plein écran |
| `/etc/udev/rules.d/99-station-blanche.rules` | Le déclencheur USB |
| `/etc/systemd/system/station-blanche-scan@.service` | Le service systemd qui lance le scan |
| `/var/log/station-blanche/` | Tous les logs des scans, par date |
| `/run/station-blanche/status` | État courant de l'UI (volatile) |
| `/etc/nftables.conf` | Pare-feu local |
| `/etc/apparmor.d/local/usr.sbin.clamd` | Confinement AppArmor |
| `/etc/station-blanche/yara-rules/` | Règles YARA locales (sources) |
| `/var/lib/station-blanche/yara-rules.yarc` | Jeu YARA compilé utilisé par le scanner |
| `/usr/local/sbin/station-blanche-yara-update` | Mise à jour + compilation des règles YARA |
| `/usr/local/sbin/station-blanche-update` | Mise à jour de la station depuis le dépôt Git |
| `/opt/station-blanche/` | Clone du dépôt Git : **source de vérité** de la station |

---

## 4. Installation — déploiement sur un nouveau poste

### 4.1. Pré-requis matériels

- Un PC quelconque, x86_64, depuis 5-10 ans (Core i3 et plus, 4 Go RAM
  minimum, **8 Go recommandés**).
- Un disque dur ou SSD de 60 Go minimum.
- Plusieurs **ports USB 3.0 accessibles en façade**.
- Un écran (HDMI ou VGA).
- Un clavier filaire (pour l'admin locale en cas de besoin).
- **Pas de Wi-Fi ni de Bluetooth** : à désactiver dans le BIOS, ou
  utiliser une machine sans.

### 4.2. Pré-requis réseau (à valider avec l'admin réseau)

- VLAN dédié créé sur le switch.
- Port physique attribué à ce VLAN.
- Plan d'adressage : IP fixe + passerelle + DNS.
- Règles pare-feu périmètre :
  - **Sortant** : `*.debian.org` et `*.clamav.net` en 80/443, DNS, NTP
  - **Entrant** : SSH depuis le bastion admin uniquement
  - **DENY total** entre ce VLAN et le LAN production

### 4.3. Procédure pas à pas

#### Étape 1 — Installation Debian 13

1. Démarrer sur la clé d'installation Debian 13 (netinst amd64).
2. Choisir « Install » (pas « Graphical install »).
3. Pendant l'installeur :
   - Langue : Français
   - Nom de machine : `station-blanche` (ou conforme à la nomenclature
     de l'entreprise)
   - Mot de passe root : à noter dans le coffre-fort de mots de passe
   - Compte utilisateur : `admin` (avec mot de passe également noté)
   - **Configuration réseau : choisir « manuelle »** et saisir l'IP
     statique préparée à l'étape 4.2
   - Partitionnement : « assisté — tout sur un seul partition »
   - **À l'étape « Sélection des logiciels » : DÉCOCHER TOUS les
     environnements de bureau**. Garder uniquement :
     - SSH server
     - Standard system utilities

> ⚠️ **Ne pas installer GNOME, XFCE, KDE, etc.** Le script d'install
> de la station pose son propre environnement minimal (Openbox + yad).
> Un environnement de bureau ferait conflit.

4. Après reboot, se connecter en root au clavier physique.

#### Étape 2 — Récupérer le script d'installation

```bash
# Installer git
apt update
apt install -y git

# Cloner le dépôt de la station blanche
cd /opt
git clone <URL_DU_DEPOT_GIT> station-blanche
cd station-blanche
ls -la
# Tu dois voir : install.sh, files/, docs/, tests/, README.md
```

> Demande l'URL du dépôt Git à ton responsable. Le dépôt est la
> **source de vérité** : tous les fichiers installés sont dans `files/`,
> à leur chemin de destination. On ne modifie jamais un fichier
> directement sur la station : on le modifie dans le dépôt, on pousse,
> puis on met la station à jour (§6.1).

#### Étape 3 — Personnaliser (optionnel mais recommandé)

Les réglages locaux se mettent dans un fichier `install.conf` (non
versionné, il survit donc aux `git pull`) :

```bash
cp install.conf.example install.conf
nano install.conf     # décommenter les lignes à changer
```

Variables à ajuster :

| Variable | Valeur conseillée |
|---|---|
| `KIOSK_USER` | Garder `kiosk` |
| `KIOSK_BG_COLOR` | Code couleur hexadécimal de l'identité visuelle |
| `KIOSK_LOGO_URL` | Vide par défaut (icône générique). URL d'un logo PNG/JPG (idéalement fond transparent ou même couleur que `KIOSK_BG_COLOR`) |
| `KIOSK_LOGO_WIDTH` | 800 (par défaut, bon compromis) |

Sauvegarde (`Ctrl+O`, `Entrée`, `Ctrl+X`).

#### Étape 4 — Lancer l'installation

```bash
bash install.sh
```

Ce que ça fait :

1. Vérifie qu'on est bien sur Debian 13.
2. Installe une cinquantaine de paquets (X minimal, Openbox, LightDM,
   ClamAV, YARA, nftables, etc.).
3. Crée l'utilisateur `kiosk` avec autologin.
4. Configure LightDM, Openbox, l'interface kiosque.
5. Pose le pare-feu nftables.
6. Configure AppArmor pour ClamAV.
7. Télécharge le logo, télécharge les signatures ClamAV, télécharge
   les règles YARA Florian Roth.
8. Active toutes les mises à jour automatiques.

**Durée totale : 10 à 30 minutes** selon ta connexion (les signatures
ClamAV pèsent ~300 Mo).

À la fin, tu dois voir un encadré vert avec « Station Blanche
installed. » et la liste des fichiers utiles.

#### Étape 5 — Redémarrer

```bash
systemctl reboot
```

Après reboot, la session graphique se lance automatiquement avec
l'écran d'attente « STATION BLANCHE — Insérez une clé USB ».

#### Étape 6 — Tests de validation

**Test 1 — Connexion SSH depuis le bastion admin** :

```bash
ssh root@<IP_de_la_station>
```

**Test 2 — Branche une clé saine** : tu dois voir l'enchaînement
*Clé détectée → Analyse en cours → Aucune menace détectée*.

**Test 3 — Branche une clé EICAR** (création de la clé EICAR : voir
section [6.4 Créer une clé EICAR de test](#64-créer-une-clé-eicar-de-test)) :
tu dois voir l'écran rouge « MENACE DÉTECTÉE ».

**Test 4 — Vérification du durcissement** :

```bash
# Pare-feu actif et configuré
nft list ruleset

# IPv6 désactivé
sysctl net.ipv6.conf.all.disable_ipv6   # → doit retourner 1

# Services tournent
systemctl is-active lightdm ssh nftables clamav-daemon clamav-freshclam
# → tous doivent retourner « active »

# AppArmor enforce sur clamd
aa-status | grep clamd
# → doit afficher /usr/sbin/clamd en enforce mode

# Aucun service à l'écoute sauf SSH
ss -tlnp
# → seul sshd doit apparaître
```

#### Étape 7 — Restreindre SSH au bastion admin (durcissement supplémentaire)

Par défaut, le pare-feu local autorise SSH depuis n'importe quelle IP.
En production, on restreint à l'IP du bastion d'administration.

```bash
nano /etc/nftables.conf
```

Cherche la ligne :
```
tcp dport 22 ct state new accept
```

Remplace par (en mettant l'IP réelle du bastion) :
```
ip saddr 192.168.10.5 tcp dport 22 ct state new accept
```

Puis :
```bash
nft -c -f /etc/nftables.conf   # vérifie la syntaxe (doit ne rien dire)
systemctl reload nftables       # applique
```

> ⚠️ **Faire le test depuis le bastion AVANT de quitter ta session SSH
> en cours.** Si tu te trompes d'IP, tu te bloques toi-même et tu
> devras aller au clavier physique pour corriger.

#### Étape 8 — Afficher la procédure utilisateur à côté de la station

Imprime et plastifie l'affichette qu'on trouve dans le manuel détaillé
(section 2.8). Texte type :

> **STATION D'ANALYSE DES CLÉS USB**
> Avant de brancher votre clé USB sur votre poste de travail,
> passez-la ici :
> 1. Branchez la clé sur l'un des ports en façade.
> 2. Attendez l'analyse (10 secondes à 2 minutes).
> 3. Lisez le verdict :
>    - **Vert** : la clé est saine, vous pouvez l'utiliser sur le
>      réseau.
>    - **Rouge** : la clé contient une menace. NE LA BRANCHEZ PAS sur
>      votre poste. Apportez-la au service informatique.
> 4. Retirez la clé proprement.
> En cas de doute, contactez l'assistance informatique.

---

## 5. Utilisation au quotidien

### 5.1. Pour l'utilisateur final

C'est trivial : il branche, il attend, il regarde le verdict, il
retire. Aucune interaction au clavier ou à la souris. Aucun login.

### 5.2. Pour toi (technicien support N2)

Tu n'interagis quasiment pas avec la station au quotidien. Elle
s'auto-gère. Les seules interventions à prévoir :

1. **Quand un utilisateur signale une « clé infectée »** : récupérer
   le log du scan correspondant pour identifier précisément la menace
   (voir [§7.1](#71-récupérer-le-log-dun-scan)).
2. **Quand un utilisateur signale un écran orange « analyse
   incomplète »** : lire le fichier `.unscanned` du scan (§7.1) pour
   savoir ce qui n'a pas pu être ouvert (souvent une archive chiffrée).
3. **Mise à jour mensuelle / trimestrielle** : lancer
   `station-blanche-update` pour récupérer les améliorations (voir [§6.1](#61-mettre-à-jour-le-script-dinstall)).
4. **Surveillance** : vérifier de temps en temps que les services
   tournent bien et que les signatures sont à jour (voir [§6.3](#63-vérifier-la-santé-de-la-station)).

---

## 6. Maintenance

### 6.1. Mettre à jour le script d'install

```bash
ssh root@<IP_station>
station-blanche-update
# équivaut à : git -C /opt/station-blanche pull --ff-only && bash install.sh
```

Le script est **idempotent** : tu peux le relancer autant de fois que
tu veux, il refait juste ce qui a bougé. Aucun risque de casser une
install existante.

Les réglages locaux (`install.conf`) ne sont pas versionnés : le
`git pull` ne les écrase pas. Un reboot n'est utile que si l'interface
kiosque a changé (`systemctl restart lightdm` suffit).

### 6.2. Mise à jour des règles YARA

C'est automatique : le timer `station-blanche-yara-update.timer`
(installé et activé par `install.sh`) lance chaque lundi vers 03:00
`station-blanche-yara-update`, qui :

1. fait un `git pull` de `/opt/signature-base` (règles Florian Roth) ;
2. garde uniquement les fichiers de règles qui compilent avec la version
   de YARA installée (les autres sont ignorés et comptés) ;
3. compile les règles locales + signature-base en un seul fichier
   `/var/lib/station-blanche/yara-rules.yarc`, remplacé seulement si la
   compilation réussit.

```bash
# Dernière exécution et résultat
systemctl list-timers station-blanche-yara-update.timer
journalctl -u station-blanche-yara-update -n 5

# Lancer une mise à jour à la main
station-blanche-yara-update            # avec git pull
station-blanche-yara-update --offline  # recompile seulement (après ajout d'une règle locale)
```

Pour ajouter une règle maison : la déposer dans
`files/etc/station-blanche/yara-rules/` **dans le dépôt Git**, puis
`station-blanche-update`.

### 6.3. Vérifier la santé de la station

À intégrer dans la routine de check mensuelle :

```bash
ssh root@<IP_station>

# Tous les services critiques tournent ?
systemctl is-active lightdm ssh nftables clamav-daemon clamav-freshclam unattended-upgrades

# Quand a-t-on appliqué les derniers patches Debian ?
journalctl -u unattended-upgrades --since "30 days ago" --no-pager | tail -20

# Quand ont été mises à jour les signatures ClamAV ?
ls -la /var/lib/clamav/*.cvd /var/lib/clamav/*.cld 2>/dev/null

# Combien de scans ces 30 derniers jours ?
ls /var/log/station-blanche/ | grep -c '^scan-'

# Y a-t-il des règles pare-feu en mémoire ?
nft list ruleset | head -5

# Espace disque ok ?
df -h /
```

Tout doit retourner du positif. Sinon, voir [Dépannage](#7-dépannage).

### 6.4. Créer une clé EICAR de test

> Pour valider toute la chaîne sans clé physique, le dépôt fournit
> `tests/usb-gadget-test.sh` : il émule des clés USB (saine, EICAR,
> YARA, archive chiffrée, fichier trop gros, deux partitions, clé
> vierge) et vérifie le verdict de chacune.
> `bash /opt/station-blanche/tests/usb-gadget-test.sh`


EICAR est un faux virus standardisé, reconnu par tous les antivirus.
C'est l'outil de test universel. Procédure depuis la station
elle-même :

```bash
ssh root@<IP_station>

# 1. Désactiver temporairement le déclenchement auto pour préparer
#    la clé sans qu'elle soit immédiatement scannée
systemctl stop 'station-blanche-scan@*.service' 2>/dev/null
mv /etc/udev/rules.d/99-station-blanche.rules{,.disabled}
udevadm control --reload-rules

# 2. Brancher la clé USB sur la station. Identifier le device :
lsblk -o NAME,SIZE,FSTYPE,TRAN,MOUNTPOINT
# Note le nom de la partition (par exemple sdb1, sdc1)

# 3. Monter en lecture-écriture
mkdir -p /mnt/eicartest
mount /dev/sdb1 /mnt/eicartest   # adapter sdb1

# 4. Écrire le fichier EICAR
echo -n 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
    > /mnt/eicartest/eicar.com

# Vérification (la signature MD5 attendue est connue mondialement)
md5sum /mnt/eicartest/eicar.com
# → doit afficher : 44d88612fea8a8f36de82e1278abb02f

# 5. Démonter
sync
umount /mnt/eicartest
rmdir  /mnt/eicartest

# 6. Réactiver le déclenchement automatique
mv /etc/udev/rules.d/99-station-blanche.rules{.disabled,}
udevadm control --reload-rules

# 7. DÉBRANCHER physiquement la clé puis la rebrancher
#    → l'écran rouge « MENACE DÉTECTÉE » doit s'afficher
```

### 6.5. Rotation et archivage des logs

Les logs s'accumulent dans `/var/log/station-blanche/`. Un fichier par
scan, ~150 octets chacun. À ce rythme, c'est anodin (mille scans =
quelques Ko). Mais pour suivre les recommandations PSSI :

```bash
# Archiver les logs de plus de 90 jours
find /var/log/station-blanche/ -type f -mtime +90 \
    -exec tar -rvf /var/log/station-blanche/archive-$(date +%Y%m).tar.gz {} \; \
    -delete
```

Pour un suivi sérieux : configurer rsyslog pour pousser les logs vers
le SIEM de l'entreprise. Demander à l'équipe sécurité.

---

## 7. Dépannage

### 7.1. Récupérer le log d'un scan

```bash
ssh root@<IP_station>
cd /var/log/station-blanche/

# Lister par date (le plus récent en bas)
ls -lt | tail

# Chaque scan (un par clé, toutes partitions comprises) produit :
#   scan-YYYYMMDD-HHMMSS-sdb.log            ← déroulé : partitions, montages, bilan
#   scan-YYYYMMDD-HHMMSS-sdb.log.clamav     ← sortie de clamdscan (FOUND / ERROR)
#   scan-YYYYMMDD-HHMMSS-sdb.log.yara       ← correspondances YARA
#   scan-YYYYMMDD-HHMMSS-sdb.log.threats    ← toutes les menaces, deux moteurs
#   scan-YYYYMMDD-HHMMSS-sdb.log.unscanned  ← ce qui n'a pas pu être analysé

# Lire le dernier
LAST=$(ls -t scan-*.log | grep -v '\.log\.' | head -1)
cat "$LAST" "$LAST".threats "$LAST".unscanned
```

### 7.2. L'écran reste noir au boot

LightDM n'a pas démarré. Bascule en console (Ctrl+Alt+F2), connecte-toi
en root, puis :

```bash
systemctl status lightdm
journalctl -u lightdm -n 50 --no-pager
# Diagnostic le plus fréquent : un driver vidéo mal détecté.
# Solution : installer le firmware non-free correspondant
apt install -y firmware-misc-nonfree firmware-linux
systemctl restart lightdm
```

### 7.3. L'écran kiosque reste sur « ANALYSE EN COURS » trop longtemps

**Cas 1 — Le scan est vraiment long** (clé NTFS de plusieurs Go bien
remplie) : attends 1-2 minutes par Go avec quelques fichiers, ou
beaucoup plus pour une clé avec des milliers de petits fichiers.

**Cas 2 — Le scan est bloqué** :

```bash
ssh root@<IP_station>

# Le service est-il toujours en cours ?
systemctl status 'station-blanche-scan@*.service' --no-pager

# Le ClamAV daemon tourne ?
systemctl is-active clamav-daemon

# AppArmor bloque-t-il ClamAV ? (cause connue si signature corrompue)
journalctl -k --since "10 minutes ago" | grep -i 'apparmor.*clamd'

# Solution générique : redémarrer la session kiosque
echo state=idle > /run/station-blanche/status
systemctl restart lightdm
```

### 7.4. Le scan retourne instantanément 0 fichier analysé

Symptôme : log de scan qui affiche `Time: 0.07 sec` et plein de
« Total errors ». C'est qu'AppArmor empêche clamd d'accéder au mount.

```bash
# Vérifier l'override AppArmor
cat /etc/apparmor.d/local/usr.sbin.clamd

# Doit contenir au minimum :
# /mnt/station-blanche/ r,
# /mnt/station-blanche/** rk,

# Si absent ou corrompu, le script install.sh le recrée :
bash /opt/station-blanche/install.sh
```

### 7.5. Une clé USB n'est pas détectée

```bash
# Diagnostic : que voit udev pour cette clé ?
lsblk -o NAME,SIZE,FSTYPE,TRAN,MOUNTPOINT
# Vérifie que la clé apparaît avec TRAN=usb et un FSTYPE non-vide

# Si TRAN n'est pas usb (par exemple disque dur USB en pont SATA),
# c'est probablement le pont USB-SATA. La règle udev de la station
# matche correctement ce cas (via SUBSYSTEMS="usb") mais vérifie :
udevadm info --query=property --name=/dev/sdb | grep -E 'ID_BUS|DEVTYPE'

# Si aucune partition n'a de FSTYPE → la clé n'a pas de système de
# fichiers lisible (clé brute, LUKS chiffré). La station affiche alors
# un écran d'erreur : elle ne peut pas l'analyser, par design.
```

### 7.6. Mise à jour des signatures ClamAV en échec

```bash
# Forcer une mise à jour manuelle
systemctl stop clamav-freshclam
freshclam
systemctl start clamav-freshclam

# Si freshclam dit « connexion refusée » : le pare-feu périmètre
# bloque la sortie. Vérifier avec :
curl -I https://database.clamav.net/
# Si timeout : ouvrir une demande de règle pare-feu
```

### 7.7. SSH inaccessible

Cas typique : on a restreint SSH à une IP de bastion et le bastion a
changé d'IP. Solution : aller au clavier physique de la station,
se connecter en root, et :

```bash
# Restaurer une règle SSH ouverte temporairement
sed -i 's|ip saddr [^ ]* tcp dport 22|tcp dport 22|' /etc/nftables.conf
nft -f /etc/nftables.conf
# Mettre à jour la règle au propre depuis le bastion une fois reconnecté
```

### 7.8. La station semble lente

```bash
# Charge système
top -bn1 | head -10
uptime

# Mémoire
free -h

# Espace disque
df -h

# clamav-daemon utilise typiquement ~1 Go de RAM pour les signatures
# en mémoire. C'est normal.
```

---

## 8. Annexes — commandes utiles

### Commandes de diagnostic rapide

```bash
# État courant de l'UI
cat /run/station-blanche/status

# Forcer un état précis (test manuel sans clé)
echo state=idle     > /run/station-blanche/status
echo state=scanning > /run/station-blanche/status
echo state=clean    > /run/station-blanche/status
echo state=partial  > /run/station-blanche/status

# Lister tous les services station-blanche
systemctl list-units 'station-blanche-*'

# Logs en temps réel d'un scan en cours
journalctl -u 'station-blanche-scan@*' -f

# Version des signatures ClamAV chargées
sigtool --info /var/lib/clamav/daily.cld 2>/dev/null
sigtool --info /var/lib/clamav/main.cvd

# Règles YARA : taille et date du jeu compilé, dernière mise à jour
ls -l /var/lib/station-blanche/yara-rules.yarc
journalctl -u station-blanche-yara-update -n 3

# Recharger le pare-feu après modification
nft -c -f /etc/nftables.conf && nft -f /etc/nftables.conf

# Vue d'ensemble du pare-feu
nft list ruleset

# Surveillance live des événements USB
udevadm monitor --subsystem-match=block
```

### Fichiers et chemins par catégorie

**Pour comprendre ce que fait la station** :
- `/usr/local/sbin/station-blanche-scan` — script du scanner
- `/usr/local/bin/station-blanche-kiosk` — interface UI
- `/opt/station-blanche/` — dépôt Git (install.sh + files/)

**Pour vérifier la sécurité** :
- `/etc/nftables.conf` — pare-feu local
- `/etc/apparmor.d/local/usr.sbin.clamd` — confinement AppArmor
- `/etc/sysctl.d/90-station-blanche.conf` — durcissement noyau
- `/etc/modprobe.d/blacklist-usb-net.conf` — modules USB-réseau bloqués

**Pour les mises à jour** :
- `/etc/apt/apt.conf.d/50unattended-upgrades` — auto-update Debian
- `/etc/clamav/freshclam.conf` — fréquence MAJ signatures
- `/opt/signature-base/` — règles YARA Florian Roth (dépôt Git)
- `/etc/station-blanche/yara-rules/` — règles YARA locales
- `/var/lib/station-blanche/yara-rules.yarc` — jeu YARA compilé (utilisé au scan)

**Pour le diagnostic** :
- `/var/log/station-blanche/` — logs de chaque scan
- `/run/station-blanche/status` — état courant de l'UI (RAM)
- `/tmp/kiosk.log` — sortie standard du kiosque graphique
- `journalctl -u clamav-daemon` — daemon antivirus
- `journalctl -u unattended-upgrades` — mises à jour automatiques

### Procédures rapides

| Situation | Action |
|---|---|
| Mettre à jour la station | `station-blanche-update` |
| Mettre à jour les règles YARA | `station-blanche-yara-update` |
| Forcer reset UI | `echo state=idle > /run/station-blanche/status` |
| Forcer MAJ signatures | `systemctl stop clamav-freshclam && freshclam && systemctl start clamav-freshclam` |
| Tester avec EICAR | Voir [§6.4](#64-créer-une-clé-eicar-de-test) |
| Récupérer le dernier log | `ls -t /var/log/station-blanche/*.log \| head -1 \| xargs cat` |
| Reboot complet | `systemctl reboot` |
| Sortir un utilisateur fantôme | `loginctl terminate-user kiosk` |

### Personnes à contacter

| Cas | Contact |
|---|---|
| Mise à jour Git du script | Responsable infra |
| Règle pare-feu périmètre à modifier | Admin réseau |
| Incident sécurité (clé infectée trouvée) | RSSI / Officier sécurité |
| Comportement utilisateur (clé branchée hors station) | Responsable formation / RGPD |

---

## Document — fin

> Ce manuel est destiné aux techniciens N2. Pour les détails techniques
> approfondis (architecture interne du script, choix de design, etc.),
> consulter le `README.md` du dépôt et le manuel développeur complet
> (`Manuel_Station_Blanche.docx`).
