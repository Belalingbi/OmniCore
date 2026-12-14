# Architecture Cybersécurité & Durcissement — OmniOS / OmniCore

Ce document détaille les mécanismes de défense en profondeur implémentés dans **OmniOS / OmniCore v2.0** pour protéger le système et les applications contre les cyberattaques modernes.

---

## 1. Surface d'Attaque & Modèle de Menaces

| Menace / Cyberattaque | Vecteur | Contre-mesure implémentée dans OmniCore |
| :--- | :--- | :--- |
| **Exploitation mémoire (ROP, shellcode, injection RWX)** | Allocation de pages simultanément inscriptibles et exécutables | Règle **W^X** stricte (`omnimmu_paging.c`, `seccomp_omni.c`, `omni_bin_loader.c`), bit `PTE_NX` / `EFER.NXE`, `CR0.WP`, `CR4.SMEP/SMAP/UMIP` |
| **Escalade de privilèges Ring 3 → Ring 0 via Syscall** | Passage d'un pointeur noyau depuis l'espace utilisateur | `omni_copy_from_user` / `omni_copy_user_cstr` vérifiant `OMNI_USER_ADDR_MAX` et les drapeaux `PTE_PRESENT \| PTE_USER` page par page |
| **Fuites d'informations noyau (KASLR/Stack leak)** | Registres résiduels au retour d'appel système | Nettoyage explicite des registres volatiles (`rcx`, `r11`) avant `iretq` + `-fstack-protector-strong` (`__stack_chk_fail`) |
| **Pivot inter-écosystèmes (Windows `.exe` compromis → Linux/macOS)** | Mémoire partagée IPC non filtrée | Politique **Zero-Trust** dans `omni_ipc.c` (`allow_cross_personality_by_default = false`), jeton de capacité obligatoire, pages IPC **jamais exécutables** |
| **Contournement de Sandbox & Path Traversal (`../`, prefix-confusion, Zip-Slip)** | `/Volumes/SharedEvil`, `\\.\PhysicalDrive0`, `../../etc/passwd` | Vérification stricte de frontière de préfixe (`uvfs_is_path_within_prefix`), rejet des caractères de contrôle, espaces `\\.\` / `\\?\` et entrées `.apk` contenant `..` |
| **Attaque Supply Chain & Rollback (`.omni` / Noyau altéré)** | Paquet modifié, clé révoquée ou version vulnérable | Empreinte **SHA-256** + signature **HMAC-SHA256** vérifiée en temps constant (`omni_ct_equal`), liste de révocation (CRL) et `min_allowed_version` |
| **Pilotes compromis / Attaque DMA (BYOVD)** | Écriture DMA hors zone autorisée | Domaines **IOMMU** par BDF PCIe (`udal_iommu.c`), vérification des bornes sans overflow, mise en quarantaine et redémarrage isolé |
| **Exfiltration réseau / SSRF / C2** | Ouverture de raw sockets ou accès `169.254.169.254` | `OmniFirewall` *deny-by-default*, blocage raw sockets, filtrage des ports, quota anti-exfiltration et blocage SSRF |
| **Altération des journaux forensiques** | Modification d'une entrée d'audit | Chaînage cryptographique **HMAC-SHA256** (`OmniGuard` & `Seccomp-Omni`) vérifiable de bout en bout |
| **Déni de Service (Syscall Flood / Wakelock Drain)** | Boucle infinie d'appels système ou maintien d'éveil CPU | Limite de débit par fenêtre (`max_syscalls_per_window`) et plafond `OmniPower` (`wakelock_max_ms`) |

---

## 2. Durcissement de la Chaîne de Compilation

Toutes les cibles hôtes sont compilées avec :
- `-std=c11 -O2 -Wall -Wextra -Werror`
- `-Wformat -Wformat-security`
- `-fstack-protector-strong` (protection contre les dépassements de pile)
- `-fPIE -D_FORTIFY_SOURCE=2` (sur Linux/POSIX)

Les cibles noyau *bare-metal* (`omnicore.elf` / `omnicore.bin`) sont compilées en mode freestanding (`-ffreestanding -mno-red-zone -mcmodel=kernel`) avec vérification matérielle `EFER.NXE`, `CR0.WP`, `CR4.SMEP`, `CR4.SMAP`, `CR4.UMIP` et `IST1` isolée pour `#PF` et `#DF`.
