#!/usr/bin/env bash
set -euo pipefail

REQUIRE_QEMU="${REQUIRE_QEMU:-0}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE.fd}"
OVMF_VARS_SRC="${OVMF_VARS_SRC:-/usr/share/OVMF/OVMF_VARS.fd}"

echo "=== [CI 1/3] Exécution des tests sécurité & fuzzing (make tests) ==="
make tests

echo "=== [CI 2/3] Exécution de la démonstration système OmniOS (make demo) ==="
make demo

echo "=== [CI 3/3] Vérification ISO UEFI & QEMU (make verify-qemu) ==="
has_tools=1
for bin in qemu-system-x86_64 xorriso objcopy; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        has_tools=0
        echo "[CI] Outil manquant : $bin"
    fi
done

if [ ! -f "$OVMF_CODE" ] || [ ! -f "$OVMF_VARS_SRC" ]; then
    has_tools=0
    echo "[CI] Firmware OVMF introuvable ($OVMF_CODE / $OVMF_VARS_SRC)"
fi

if [ "$has_tools" -eq 1 ]; then
    make verify-qemu
else
    if [ "$REQUIRE_QEMU" -eq 1 ]; then
        echo "[CI ÉCHEC] REQUIRE_QEMU=1 mais l'environnement QEMU/OVMF est incomplet." >&2
        exit 1
    fi
    echo "[CI IGNORÉ] Environnement QEMU/OVMF non installé ; tests unitaires OK."
fi
