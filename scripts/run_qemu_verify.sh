#!/usr/bin/env bash
set -euo pipefail

ISO_PATH="${1:-build/omnios_full.iso}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE.fd}"
OVMF_VARS_SRC="${OVMF_VARS_SRC:-/usr/share/OVMF/OVMF_VARS.fd}"
OVMF_VARS_TMP="${OVMF_VARS_TMP:-build/ovmf_vars_verify.fd}"
SERIAL_LOG="${SERIAL_LOG:-build/qemu_serial.log}"
TIMEOUT_SEC="${TIMEOUT_SEC:-8}"

if [ ! -f "$ISO_PATH" ]; then
    echo "[ERREUR] Image ISO introuvable : $ISO_PATH (lancez d'abord 'make uefi-iso')" >&2
    exit 1
fi

if [ ! -f "$OVMF_CODE" ] || [ ! -f "$OVMF_VARS_SRC" ]; then
    echo "[ERREUR] Firmware OVMF introuvable ($OVMF_CODE / $OVMF_VARS_SRC)" >&2
    exit 1
fi

cp "$OVMF_VARS_SRC" "$OVMF_VARS_TMP"
: > "$SERIAL_LOG"

QEMU_ACCEL_ARGS=(-cpu qemu64)
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    QEMU_ACCEL_ARGS=(-enable-kvm -cpu host)
fi

echo "[QEMU] Démarrage de $ISO_PATH (timeout=${TIMEOUT_SEC}s)..."
timeout "$TIMEOUT_SEC" qemu-system-x86_64 \
    "${QEMU_ACCEL_ARGS[@]}" \
    -m 2G \
    -nographic \
    -monitor none \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file="$OVMF_VARS_TMP" \
    -cdrom "$ISO_PATH" \
    -boot d \
    -serial "file:${SERIAL_LOG}" || true

echo "=== Sortie série capturée ==="
cat "$SERIAL_LOG"

grep -q "\[OmniCore\] GDT, IDT & TSS (IST1) 64-bit initialises, serie COM1 active." "$SERIAL_LOG"
grep -q "\[OmniCore\] BootInfo valide." "$SERIAL_LOG"

echo "[SUCCÈS] Vérification série OmniCore confirmée."
