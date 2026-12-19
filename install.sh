#!/usr/bin/env bash
# install.sh — Station Blanche USB sur Debian 13 (Trixie)
# EN: install.sh — USB clean station on Debian 13 (Trixie)
#
# Lance ce script EN ROOT, depuis le dépôt cloné, sur une Debian 13 fraîchement
# installée (avec accès réseau). Il installe et configure :
#   - Openbox + LightDM avec autologin (utilisateur kiosque)
#   - Interface kiosque plein écran (yad) qui réagit aux supports USB
#   - ClamAV + YARA, mises à jour automatiques des signatures et des règles
#   - Mises à jour de sécurité automatiques (unattended-upgrades)
#   - Montage strictement en lecture seule (ro,noexec,nosuid,nodev)
#   - Pare-feu nftables, durcissement réseau, blocage des cartes réseau USB
# EN: Run this script AS ROOT, from the cloned repository, on a fresh Debian 13
#     with network access. Every file it installs lives in files/, at its
#     destination path. The script is idempotent: re-run it after a git pull.
#
# Après installation : redémarrer, la session kiosque démarre seule.
# EN: After installation: reboot, the kiosk session starts by itself.

set -euo pipefail

# Garantit l'accès aux binaires d'administration (useradd, nft, sysctl…),
# nécessaire si le script est lancé via `su` sans `-l`.
# EN: Ensure sbin paths are present — missing from PATH after a plain `su`.
export PATH="/usr/local/sbin:/usr/sbin:/sbin:$PATH"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILES="$REPO_DIR/files"

# ---------------------------------------------------------------------------
# Réglages / Settings
# Valeurs par défaut ci-dessous ; pour les changer, copier install.conf.example
# en install.conf (non versionné) et l'éditer.
# EN: Defaults below; to change them, copy install.conf.example to
#     install.conf (not versioned) and edit it.
# ---------------------------------------------------------------------------
KIOSK_USER="kiosk"
# Couleur de fond de l'écran d'attente / Idle-screen background colour
KIOSK_BG_COLOR="#0d4b62"
# Logo affiché sur l'écran d'attente (vide = icône générique)
# EN: Logo shown on the idle screen (empty = generic icon)
KIOSK_LOGO_URL=""
# Largeur maximale du logo après redimensionnement / Max logo width (px)
KIOSK_LOGO_WIDTH=800
# Chemin local du logo (lu par l'interface) / Local logo path (read by the UI)
KIOSK_LOGO_PATH="/usr/local/share/station-blanche/logo.png"
# shellcheck source=/dev/null
[[ -f "$REPO_DIR/install.conf" ]] && source "$REPO_DIR/install.conf"

log()  { printf '\n\033[1;36m[*]\033[0m %s\n' "$*"; }
warn() { printf '\n\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\n\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# put <mode> <chemin> : installe files/<chemin> vers /<chemin>
# EN: put <mode> <path>: installs files/<path> to /<path>
put() {
    install -D -m "$1" "$FILES/$2" "/$2"
}

# ===========================================================================
# Vérifications préalables / Preflight checks
# ===========================================================================
require_root() {
    [[ $EUID -eq 0 ]] || die "Ce script doit être lancé en root / must be run as root."
    [[ -d "$FILES" ]] || die "Dossier $FILES introuvable : lancer install.sh depuis le dépôt cloné."
}

# Les noms de paquets et les origines unattended-upgrades sont liés à Debian 13.
# ASSUME_YES=1 permet de passer outre sans question (installation automatisée).
# EN: Package names and unattended-upgrades origins are tied to Debian 13.
#     ASSUME_YES=1 skips the question (automated installs).
require_debian13() {
    if ! grep -q '^VERSION_ID="13"' /etc/os-release 2>/dev/null; then
        warn "Debian 13 attendue, autre version détectée / Debian 13 expected."
        [[ "${ASSUME_YES:-0}" == 1 ]] && return 0
        read -r -p "Continuer quand même ? / Continue anyway? [y/N] " ans
        [[ "$ans" =~ ^[YyOo]$ ]] || exit 1
    fi
}

# ===========================================================================
# Paquets : pile X minimale, yad, ClamAV, YARA, nftables, SSH…
# udisks2 et gvfs sont retirés : rien ne doit concurrencer notre montage
# en lecture seule.
# EN: Packages: minimal X stack, yad, ClamAV, YARA, nftables, SSH…
#     udisks2 and gvfs are removed: nothing must compete with our
#     read-only mount logic.
# ===========================================================================
install_packages() {
    log "Installation des paquets / Installing packages"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends \
        xserver-xorg xinit x11-xserver-utils openbox lightdm \
        yad fonts-dejavu adwaita-icon-theme \
        clamav clamav-daemon clamav-freshclam clamdscan \
        yara \
        unattended-upgrades apt-listchanges \
        inotify-tools util-linux udev \
        ntfs-3g exfatprogs dosfstools \
        nftables openssh-server sudo \
        imagemagick apparmor apparmor-utils \
        ca-certificates curl git
    apt-get purge -y udisks2 gvfs 2>/dev/null || true
}

# ===========================================================================
# Compte kiosque : non privilégié, mot de passe verrouillé (autologin LightDM)
# EN: Kiosk account: unprivileged, locked password (LightDM autologin)
# ===========================================================================
create_kiosk_user() {
    log "Compte kiosque '$KIOSK_USER' / Kiosk user"
    id "$KIOSK_USER" &>/dev/null || useradd -m -s /bin/bash -c "Station Blanche Kiosk" "$KIOSK_USER"
    passwd -l "$KIOSK_USER" >/dev/null 2>&1 || true
}

# ===========================================================================
# Session graphique : autologin LightDM vers Openbox, thème GTK, autostart
# (fichiers générés ici car ils dépendent des réglages)
# EN: Graphical session: LightDM autologin into Openbox, GTK theme,
#     autostart (generated here because they depend on the settings)
# ===========================================================================
configure_session() {
    log "Session kiosque (LightDM, Openbox, GTK) / Kiosk session"
    install -d -m 755 /etc/lightdm/lightdm.conf.d
    cat > /etc/lightdm/lightdm.conf.d/50-station-blanche.conf <<EOF
[Seat:*]
autologin-user=$KIOSK_USER
autologin-session=openbox
user-session=openbox
greeter-hide-users=true
allow-guest=false
EOF
    systemctl enable lightdm >/dev/null

    local home="/home/$KIOSK_USER"
    install -d -m 755 -o "$KIOSK_USER" -g "$KIOSK_USER" \
        "$home/.config" "$home/.config/openbox" "$home/.config/gtk-3.0"

    # La CSS GTK colore la fenêtre yad elle-même (xsetroot est masqué par yad).
    # EN: This GTK CSS colours the yad window itself (xsetroot is hidden by yad).
    cat > "$home/.config/gtk-3.0/gtk.css" <<EOF
window, dialog {
    background-color: $KIOSK_BG_COLOR;
}
label {
    color: #ffffff;
}
EOF

    cat > "$home/.config/openbox/autostart" <<EOF
# Pas de mise en veille ni d'écran noir / No screen blanking
xset s off &
xset -dpms &
xset s noblank &
# Fond X11, visible pendant les transitions entre fenêtres yad
# EN: X11 background, visible between yad windows
xsetroot -solid '$KIOSK_BG_COLOR' &
# Lancement du kiosque / Start the kiosk
/usr/local/bin/station-blanche-kiosk >/tmp/kiosk.log 2>&1 &
EOF
    chown -R "$KIOSK_USER:$KIOSK_USER" "$home/.config"
}

# ===========================================================================
# Logo : téléchargé depuis KIOSK_LOGO_URL et redimensionné. Sans URL ou en
# cas d'échec, l'interface affiche l'icône générique « media-removable ».
# EN: Logo: downloaded from KIOSK_LOGO_URL and resized. Without a URL or on
#     failure, the UI shows the generic "media-removable" icon.
# ===========================================================================
download_logo() {
    install -d -m 755 "$(dirname "$KIOSK_LOGO_PATH")"
    if [[ -z "$KIOSK_LOGO_URL" ]]; then
        log "Pas de logo configuré : icône générique / No logo configured"
        rm -f "$KIOSK_LOGO_PATH"
        return 0
    fi
    log "Téléchargement du logo / Downloading logo"
    local tmp; tmp=$(mktemp --suffix=.img)
    if curl -fsSL --max-time 30 -o "$tmp" "$KIOSK_LOGO_URL"; then
        convert "$tmp" -resize "${KIOSK_LOGO_WIDTH}x" "$KIOSK_LOGO_PATH" 2>/dev/null \
            || { warn "Conversion du logo en échec, copie brute"; cp "$tmp" "$KIOSK_LOGO_PATH"; }
        chmod 644 "$KIOSK_LOGO_PATH"
    else
        warn "Téléchargement du logo en échec : icône générique"
        rm -f "$KIOSK_LOGO_PATH"
    fi
    rm -f "$tmp"
}

# ===========================================================================
# Scanner, interface, déclenchement udev et unités systemd
# EN: Scanner, UI, udev trigger and systemd units
# ===========================================================================
install_station_files() {
    log "Scanner, interface, udev, systemd"
    put 755 usr/local/sbin/station-blanche-scan
    put 755 usr/local/sbin/station-blanche-yara-update
    put 755 usr/local/sbin/station-blanche-update
    put 755 usr/local/bin/station-blanche-kiosk
    put 644 etc/udev/rules.d/99-station-blanche.rules
    put 644 etc/systemd/system/station-blanche-scan@.service
    put 644 etc/systemd/system/station-blanche-reset.service
    put 644 etc/systemd/system/station-blanche-yara-update.service
    put 644 etc/systemd/system/station-blanche-yara-update.timer
    systemctl daemon-reload
    systemctl enable station-blanche-reset.service >/dev/null
    systemctl start station-blanche-reset.service
    udevadm control --reload-rules
}

# ===========================================================================
# Mises à jour automatiques : security + updates, redémarrage à 04:00 si requis
# EN: Automatic updates: security + updates, reboot at 04:00 if required
# ===========================================================================
configure_unattended_upgrades() {
    log "unattended-upgrades"
    put 644 etc/apt/apt.conf.d/20auto-upgrades
    put 644 etc/apt/apt.conf.d/50unattended-upgrades
    systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
}

# set_clamd <option> <valeur> : fixe une option de /etc/clamav/clamd.conf
# EN: set_clamd <option> <value>: sets an option in /etc/clamav/clamd.conf
set_clamd() {
    local conf=/etc/clamav/clamd.conf
    if grep -qE "^$1 " "$conf"; then
        sed -i -E "s|^$1 .*|$1 $2|" "$conf"
    else
        echo "$1 $2" >> "$conf"
    fi
}

# ===========================================================================
# ClamAV : signatures toutes les heures, première mise à jour synchrone,
# et alertes sur ce qui n'a pas pu être analysé (fichiers chiffrés ou
# au-delà des limites) pour ne jamais conclure « sain » à tort.
# EN: ClamAV: hourly signatures, synchronous first update, and alerts on
#     whatever could not be inspected (encrypted files or beyond limits) so
#     the station never wrongly reports "clean".
# ===========================================================================
configure_clamav() {
    log "ClamAV (signatures, options d'alerte) / ClamAV"
    sed -i -E 's/^[# ]*Checks .*/Checks 24/' /etc/clamav/freshclam.conf 2>/dev/null || true

    set_clamd AlertExceedsMax yes
    set_clamd AlertEncrypted yes

    # clamd refuse de démarrer sans signatures : on télécharge d'abord.
    # EN: clamd refuses to start without signatures: download first.
    systemctl stop clamav-freshclam clamav-daemon >/dev/null 2>&1 || true
    freshclam --quiet \
        || warn "freshclam en erreur (réseau ?), les signatures seront mises à jour plus tard."
    systemctl enable --now clamav-freshclam >/dev/null 2>&1 || true
    systemctl enable clamav-daemon >/dev/null 2>&1 || true
}

# ===========================================================================
# AppArmor : clamd reste confiné (enforce) mais peut lire /mnt/station-blanche
# EN: AppArmor: clamd stays confined (enforce) but may read /mnt/station-blanche
# ===========================================================================
configure_clamav_apparmor() {
    log "AppArmor (clamd)"
    if [[ ! -f /etc/apparmor.d/usr.sbin.clamd ]]; then
        warn "Profil AppArmor de clamd absent : étape ignorée"
        return 0
    fi
    put 644 etc/apparmor.d/local/usr.sbin.clamd
    apparmor_parser -r /etc/apparmor.d/usr.sbin.clamd 2>/dev/null \
        || warn "apparmor_parser en échec : clamd risque de ne pas lire les clés"
    aa-enforce /usr/sbin/clamd >/dev/null 2>&1 || true
}

# Démarre clamd (après AppArmor et ses options) et attend le chargement des
# signatures (~1 Go en mémoire, 30 à 90 s).
# EN: Start clamd (after AppArmor and its options) and wait for the
#     signatures to load (~1 GB in RAM, 30-90 s).
start_clamd() {
    log "Démarrage de clamd (jusqu'à 2 min) / Starting clamd"
    systemctl restart clamav-daemon >/dev/null 2>&1 || true
    if clamdscan --ping=120 --quiet >/dev/null 2>&1; then
        log "clamd prêt / ready"
    else
        warn "clamd ne répond pas après 120 s : systemctl status clamav-daemon"
    fi
}

# ===========================================================================
# YARA : règles locales + signature-base, compilées en un seul jeu, mises à
# jour chaque semaine par un timer.
# EN: YARA: local rules + signature-base, compiled into a single ruleset,
#     refreshed weekly by a timer.
# ===========================================================================
configure_yara() {
    log "Règles YARA (téléchargement + compilation) / YARA rules"
    put 644 etc/station-blanche/yara-rules/baseline.yar
    # Ancienne organisation (règles copiées, non compilées) : plus utilisée
    # EN: Previous layout (copied, uncompiled rules): no longer used
    rm -rf /etc/station-blanche/yara-rules/florian-roth
    /usr/local/sbin/station-blanche-yara-update \
        || warn "Compilation YARA en échec : les analyses seront signalées incomplètes."
    systemctl enable --now station-blanche-yara-update.timer >/dev/null
}

# ===========================================================================
# Réseau : sysctl (pas d'IPv6 ni de routage), blocage des cartes réseau USB
# (BadUSB type PoisonTap), pare-feu nftables DROP par défaut. SSH reste actif.
# EN: Network: sysctl (no IPv6, no routing), USB network adapters blocked
#     (PoisonTap-style BadUSB), default-DROP nftables firewall. SSH stays on.
# ===========================================================================
configure_network_hardening() {
    log "Durcissement réseau / Network hardening"
    put 644 etc/sysctl.d/90-station-blanche.conf
    sysctl --system >/dev/null

    put 644 etc/modprobe.d/blacklist-usb-net.conf
    for mod in cdc_ether rndis_host cdc_ncm cdc_eem cdc_subset ipheth; do
        modprobe -r "$mod" 2>/dev/null || true
    done
    update-initramfs -u >/dev/null 2>&1 || true

    systemctl enable --now ssh >/dev/null 2>&1 || true

    put 644 etc/nftables.conf
    if nft -c -f /etc/nftables.conf; then
        systemctl enable --now nftables >/dev/null 2>&1 || true
        systemctl reload nftables >/dev/null 2>&1 || nft -f /etc/nftables.conf
    else
        warn "Configuration nftables invalide : pare-feu NON activé."
    fi
}

final_message() {
    cat <<'EOF'

============================================================
 Station Blanche installée / installed.

 Étapes suivantes / Next steps:
   1. Redémarrer / Reboot:  systemctl reboot
   2. L'écran « STATION BLANCHE » s'affiche au démarrage.
   3. Brancher un support USB : l'analyse démarre seule.

 Fichiers utiles / Useful files:
   - Journaux d'analyse : /var/log/station-blanche/
   - État courant       : /run/station-blanche/status
   - Règles YARA        : /etc/station-blanche/yara-rules/ (sources)
                          /var/lib/station-blanche/yara-rules.yarc (compilé)

 Vérifications / Checks:
   nft list ruleset
   systemctl status clamav-daemon station-blanche-yara-update.timer
   ss -tlnp                          # seul sshd doit écouter
============================================================
EOF
}

main() {
    require_root
    require_debian13
    install_packages
    create_kiosk_user
    configure_session
    download_logo
    install_station_files
    configure_unattended_upgrades
    configure_clamav
    configure_clamav_apparmor
    start_clamd
    configure_yara
    configure_network_hardening
    final_message
}

main "$@"
