<p align="center">
  <img src="LOGO.jpg" alt="OmniOS / OmniCore Logo" width="220" />
</p>

<h1 align="center">OmniOS / OmniCore</h1>

<p align="center">
  <strong>Méta-Système d'Exploitation Universel Multi-ABI & Micro-Noyau Durci</strong><br/>
  Exécution unifiée d'écosystèmes <b>Linux (ELF64)</b>, <b>Windows (PE64/Win32)</b>, <b>macOS (Mach-O 64)</b> et <b>Android (APK/ART)</b> avec sécurité <i>Zero-Trust</i>, isolation matérielle et démarrage UEFI vérifié.
</p>

<p align="center">
  <a href=".github/workflows/omnios-ci.yml"><img src="https://img.shields.io/badge/CI-Linux%20%26%20Windows-blue" alt="CI"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green" alt="License: MIT"/></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Hardened%20W%5EX%20%7C%20HMAC--SHA256-critical" alt="Security"/></a>
</p>

---

## Vision

**OmniOS** (propulsé par le micro-noyau hybride **OmniCore**) est conçu pour devenir une plateforme universelle capable de faire cohabiter des applications issues des 4 grands écosystèmes (**Linux**, **Windows**, **macOS**, **Android**) sans machine virtuelle lourde, tout en appliquant une architecture **Security by Design** :

- **Micro-Noyau Minimaliste *Ring 0*** (`src/kernel/`) : Ordonnanceur Round-Robin avec bascule `CR3`, allocateur physique bitmap (`OmniPMM`), MMU x86_64 4 niveaux (`OmniMMU`) avec **W^X** strict, `EFER.NXE`, `CR0.WP`, `CR4.SMEP/SMAP/UMIP` et pile `IST1` dédiée aux fautes `#PF` / `#DF`.
- **Démarrage UEFI Vérifié (`OmniBoot`)** (`src/boot/omniboot_efi.c`) : Chargeur PE32+ `BOOTX64.EFI` vérifiant l'intégrité **SHA-256 / HMAC-SHA256** du noyau `OMNICORE.BIN` avant `ExitBootServices`.
- **Chargeur Binaire Universel** (`src/subsystems/omni_bin_loader.c`) : Détection et chargement sécurisé **ELF64**, **PE64/COFF**, **Mach-O 64** et **APK/DEX** avec validation anti-overflow, contrôle de plage utilisateur canonique, vérification du point d'entrée en segment `RX` et blocage Zip-Slip.
- **Système de Fichiers & Registre Unifiés (`UVFS`)** (`src/subsystems/uvfs_manager.c`) : Normalisation `C:\...` ↔ `/Volumes/Drive_C/...`, sensibilité à la casse configurable, émulation *ADS* NTFS, **Registre Virtuel isolé par PID**, et protection anti-traversée / anti-prefix-confusion.
- **Défense en Profondeur & Cybersécurité** (`src/security/`, `src/crypto/`):
  - **Seccomp-Omni & `omni_copy_from_user`** : Filtrage contextuel des appels système, limite anti-DoS, blocage des pointeurs noyau forgés depuis *Ring 3*.
  - **IPC *Zero-Copy* Zero-Trust** (`src/kernel/omni_ipc.c`) : Isolation inter-personnalités par défaut, jetons de capacité et interdiction des régions partagées exécutables.
  - **`UDAL` / IOMMU** (`src/subsystems/udal_iommu.c`) : Confinement DMA des pilotes PCIe (BDF), détection de faute DMA, mise en quarantaine et redémarrage sans *Kernel Panic*.
  - **`OmniStore`** (`src/subsystems/omnistore_pkg.c`) : Paquets `.omni` vérifiés par **SHA-256 + HMAC-SHA256** (comparaison en temps constant), liste de révocation (CRL) et anti-*rollback*.
  - **`OmniFirewall` & `OmniGuard`** : Pare-feu *deny-by-default* par application (anti-exfiltration / anti-SSRF) et journaux d'audit chaînés **HMAC-SHA256**.
- **Services Unifiés** : `OmniCompositor` (Wayland + GDI/DX + CoreAnimation + SurfaceFlinger *zero-copy*), `OmniAudio` (*ring-buffer* temps réel), `OmniPower` (plafonnement des *wakelocks*) et `OmniBlue` (coffre-fort SHA-256 des clés Bluetooth).

---

## Architecture du Dépôt

```text
OmniCore/
├── include/                  # En-têtes unifiés (noyau, crypto, sécurité, sous-systèmes)
├── src/
│   ├── boot/                 # OmniBoot UEFI (BOOTX64.EFI)
│   ├── cli/                  # Shell interactif & démonstrateur universel (omnios)
│   ├── crypto/               # SHA-256 (FIPS 180-4), HMAC-SHA256, comparaison temps constant
│   ├── kernel/               # OmniCore: GDT/IDT/TSS, PMM, OmniMMU, Scheduler, IPC, Syscall
│   ├── security/             # Seccomp-Omni, OmniGuard, OmniFirewall
│   └── subsystems/           # UVFS, UDAL/IOMMU, Chargeur 4-OS, OmniStore, Compositor, Audio/Power/Blue
├── tests/                    # Suite de tests sécurité anti-exploit & harnais de fuzzing
├── policies/                 # Politiques OmniGuard YAML & exemple de manifeste .omni
├── docs/                     # PRD, TRD & Architecture Cybersécurité
├── scripts/                  # Build universel Python, scripts CI & vérification QEMU/OVMF
├── .github/workflows/        # Pipeline GitHub Actions (Linux + Windows)
├── Makefile                  # Build GNU Make (Linux / CI / QEMU)
├── SECURITY.md               # Politique de sécurité et modèle de menaces
└── LICENSE                   # Licence MIT
```

---

## Démarrage Rapide (Windows, Linux, macOS)

### Option 1 : Build Universel Cross-Plateforme via Python (Recommandé)

Sur **Windows**, **Linux** ou **macOS**, utilisez `scripts/build.py` (détecte automatiquement `gcc`, `clang` ou `ziglang`) :

```bash
# (Optionnel sur Windows si aucun compilateur C n'est installé)
pip install ziglang

# Compiler OmniOS, exécuter tous les tests sécurité & fuzzing, lancer la démo et générer BOOTX64.EFI + omnicore.bin
python scripts/build.py --all
```

Lancer le shell interactif **OmniOS** :
```bash
# Windows
.\build\omnios.exe

# Linux / macOS
./build/omnios
```

Inspecter et valider un binaire réel (`.exe`, `.elf`, Mach-O, `.apk`) avec **OmniLoader** :
```bash
./build/omnios --inspect chemin/vers/binaire
```

### Option 2 : GNU Make + QEMU / OVMF (Linux)

```bash
make tests        # Exécute les tests unitaires, sécurité et fuzzing
make demo         # Lance la simulation multi-OS et attaques/défenses
make uefi-iso     # Construit build/omnios_full.iso (BOOTX64.EFI + OMNICORE.BIN)
make verify-qemu  # Démarre sous QEMU + OVMF et vérifie les traces série COM1
```

---

## Documentation Technique

- [Product Requirements Document (PRD)](docs/PRD.md)
- [Technical Requirements Document (TRD)](docs/TRD.md)
- [Architecture Cybersécurité & Durcissement](docs/CYBERSECURITY_HARDENING.md)
- [Politique de Sécurité](SECURITY.md)
- [Guide de Contribution](CONTRIBUTING.md)

---

## Exporter / Publier sur GitHub (`https://github.com/Belalingbi/`)

```bash
git init
git add .
git commit -m "feat: OmniOS / OmniCore v2.0 - Universal Hardened Meta-OS"
git branch -M main
git remote add origin https://github.com/Belalingbi/OmniCore.git
git push -u origin main
```
