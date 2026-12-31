#!/usr/bin/env bash
# Ajoute (ou retire avec --retirer) les adresses secondaires du lab sur une interface.
# Usage : sudo ./lab/ajouter-adresses.sh enp0s8 [--retirer]
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "indiquez l'interface reliée au réseau privé hôte, par exemple enp0s8" >&2
    exit 1
fi
IFACE="$1"
ACTION="add"
[[ "${2:-}" == "--retirer" ]] && ACTION="del"

ADDRESSES=(192.168.56.10 192.168.56.11 192.168.56.12 192.168.56.13 192.168.56.21)

if [[ $EUID -ne 0 ]]; then
    echo "ce script doit être lancé avec sudo" >&2
    exit 1
fi

for address in "${ADDRESSES[@]}"; do
    if [[ "$ACTION" == "add" ]] && ip -4 addr show dev "$IFACE" | grep -q "inet $address/"; then
        echo "$address déjà présente sur $IFACE"
        continue
    fi
    ip addr "$ACTION" "$address/24" dev "$IFACE" && echo "$ACTION $address sur $IFACE"
done

echo "Ces adresses disparaissent au redémarrage, relancez le script si besoin."
