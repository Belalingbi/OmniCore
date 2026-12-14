# Technical Requirements Document (TRD) — OmniOS / OmniCore

- **Version** : 2.0.0
- **Statut** : Architecture Technique, Bas Niveau, ABI & Cybersécurité
- **Système Cible** : OmniOS / OmniCore (x86_64 / ARM64)

---

## 1. Architecture en Couches & Composants

- **Démarrage (`OmniBoot`)** : Chargeur UEFI natif (`BOOTX64.EFI`) vérifiant l'empreinte **SHA-256** et **HMAC-SHA256** du noyau `OMNICORE.BIN`, récupérant la *Memory Map*, appelant `ExitBootServices` et transférant le contrôle à `kernel_main`.
- **Noyau Hôte (`OmniCore`) & `OmniMMU`** : Micro-noyau hybride gérant l'ordonnancement Round-Robin des threads (`omni_sched.c`), l'allocateur physique bitmap (`omni_pmm.c`), l'IPC *zero-copy* *Zero-Trust* (`omni_ipc.c`), le routage sécurisé des *syscalls* par `OmniPersonality` (`omni_syscall.c`) avec validation `omni_copy_from_user`, et la pagination x86_64 4 niveaux (`omnimmu_paging.c`) avec *W^X*, `CR0.WP`, `SMEP`/`SMAP`/`UMIP` et `IST1`.
- **Couche Matérielle (`UDAL`)** : Contrats unifiés par classe (`DISPLAY`, `STORAGE`, `NETWORK`, `AUDIO`, `INPUT`), domaines IOMMU par périphérique/BDF PCIe et gestion des interruptions (`IRQ` / `MSI` / `MSI-X`) avec mise en quarantaine et redémarrage automatique.
- **Stockage & Registre (`UVFS`)** : Traduction des chemins (`C:\...` ↔ `/Volumes/Drive_C/...`), normalisation de la casse, émulation *ADS* NTFS, **Registre Virtuel isolé par PID**, et défense stricte contre *path traversal*, espaces de noms Win32 bruts (`\\.\`) et *prefix-confusion*.
- **Services Unifiés** : `OmniCompositor`, `OmniNet` / `OmniFirewall`, `OmniAudio`, `OmniPower`, `OmniBlue`.
- **Paquets (`OmniStore` / `.omni`)** : Manifestes vérifiés cryptographiquement par trousseau de clés (`OmniKeyRing`), **HMAC-SHA256**, CRL de révocation et compteur anti-*rollback*.

---

## 2. Couches de Traduction d'ABI & Chargeur Universel

1. **Linux (`ELF64` / `POSIX`)** : Validation `PT_LOAD`, `PT_INTERP`, `ET_DYN` (ASLR/PIE), chevauchement de segments, *W^X* et plage utilisateur canonique.
2. **Windows (`PE64/COFF` / `Win32` / `NT` / Registre)** : Validation en-têtes DOS/NT PE32+, `DYNAMIC_BASE`, sections non chevauchantes, *W^X*, et Registre Virtuel isolé par PID.
3. **macOS (`Mach-O 64` / `XNU` / `BSD`)** : Validation `MH_MAGIC_64`, `MH_PIE`, `LC_SEGMENT_64`, `LC_MAIN`, *W^X* et vérification du point d'entrée dans `__TEXT`.
4. **Android (`APK/DEX` / `ART` / `Bionic`)** : Détection archive ZIP/APK, blocage **Zip-Slip** (`..` dans les entrées), mappage isolé `ART_RUNTIME` (`RX`) et `APK_DEX_RO` (`RO`).

---

## 3. Stratégie de Validation & CI

- Compilation durcie (`-std=c11 -O2 -Wall -Wextra -Werror -Wformat-security -fstack-protector-strong`).
- Suite de tests unitaires et anti-exploit (`tests/test_security_suite.c`).
- Harnais de fuzzing (`tests/test_fuzz_security.c`).
- Intégration continue multi-OS via GitHub Actions (`.github/workflows/omnios-ci.yml`) sur Ubuntu et Windows, incluant génération `BOOTX64.EFI` + `omnicore.bin` et vérification QEMU/OVMF.
