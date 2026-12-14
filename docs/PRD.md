# Product Requirements Document (PRD) — OmniOS / OmniCore

- **Version** : 2.0.0
- **Statut** : Spécification Produit, Sécurité & Conformité
- **Produit** : OmniOS (Méta-Système d'Exploitation Universel propulsé par le micro-noyau OmniCore)

---

## 1. Vision & Proposition de Valeur

OmniOS est un méta-système d'exploitation hybride et multiplateforme conçu pour exécuter nativement des applications et manipuler des fichiers issus des écosystèmes **Windows** (PE/Win32), **macOS/iOS** (Mach-O/XNU/Cocoa), **Linux** (ELF/POSIX) et **Android** (APK/ART/Bionic), sans virtualisation matérielle lourde, sans *dual-boot* ni émulation lente de processeur sur architecture correspondante.

### Objectifs Produit Clés
1. **Interopérabilité unifiée** : Faire cohabiter des applications de plusieurs OS sur un même bureau (`OmniCompositor`) avec un stockage unifié (`UVFS`) et un gestionnaire de paquets unique (`OmniStore`).
2. **Performance proche du natif** : Privilégier la traduction d'ABI, le partage mémoire/GPU *zero-copy* et l'exécution directe sur le CPU hôte lorsque l'architecture physique correspond (avec traduction JIT uniquement en cas d'écart d'architecture CPU).
3. **Sécurité de conception (*Security by Design*)** : Cloisonner chaque application et chaque *personnalité* afin qu'une compromission ou un défaut dans un sous-système n'affecte ni le noyau ni les autres écosystèmes.

---

## 2. Personas & Cas d'Usage

- **Utilisateur Polyvalent / Créateur / Gamer** : Exécute simultanément des applications Windows, Linux, macOS et Android avec un affichage unifié, un routage audio par application (`OmniAudio`), un appairage Bluetooth unique (`OmniBlue`), une traduction des entrées/manettes (`OmniHID`) et un contrôle simple des permissions via `OmniGuard`.
- **Professionnel / Environnement Sensible à la Cybersécurité** : Exécute des applications hétérogènes sous *sandboxing* strict, pare-feu centré sur l'application (`OmniFirewall`), vérification cryptographique des images/paquets, révocation/anti-*rollback* et isolation des pilotes (`UDAL` / IOMMU).

---

## 3. Exigences Fonctionnelles (FR)

- **FR-01 (`OmniBoot`)** : Démarrer en mode UEFI natif (`BOOTX64.EFI`) avec vérification cryptographique **SHA-256 / HMAC-SHA256** avant transfert de contrôle au micro-noyau `OmniCore`.
- **FR-02 (Exécution Multi-Écosystème)** : Détecter le format binaire (`PE/COFF`, `Mach-O`, `ELF`, `APK`) et router l'exécution vers la *personnalité* adaptée (avec traduction JIT si l'architecture diffère du CPU hôte).
- **FR-03 (`UVFS` & Registre Virtuel)** : Unifier l'arborescence (`/System`, `/Volumes/...`), traduire les chemins, gérer la sensibilité à la casse et les *ADS* NTFS, et virtualiser le Registre Windows avec isolation stricte par PID.
- **FR-04 (Affichage, Audio, Énergie & Périphériques)** : Unifier le rendu graphique (`OmniCompositor` / Wayland), le mixage audio (`OmniAudio`), la gestion énergétique (`OmniPower`) et les périphériques (`OmniBlue`, `OmniHID`).
- **FR-05 (`OmniStore` / `.omni`)** : Encapsuler les applications avec `manifest.json`, vérifier la signature **HMAC-SHA256**, la révocation (CRL) et la version minimale, mutualiser les dépendances partagées et appliquer le profil de *sandboxing* au déploiement.
- **FR-06 (`OmniGuard`)** : Offrir un contrôle granulaire des autorisations (réseau, volumes, registre virtuel, périphériques) et un suivi d'audit protégé chaîné cryptographiquement.

---

## 4. Exigences Sécurité, Cybersécurité, Durcissement & Conformité (SR)

### 4.1 Cryptographie, Secure Boot UEFI & Révocation
- **Primitives** : Utilisation de **SHA-256** (FIPS 180-4) et **HMAC-SHA256** (RFC 2104) avec comparaison en temps constant (`omni_ct_equal`) pour l'intégrité des images de boot, manifestes `manifest.json`, *payloads* `.omni` et du chaînage d'audit `OmniGuard`.
- **Coffre-fort & Clés** : Stockage sécurisé des empreintes de clés de liaison Bluetooth (`OmniBlue`) et secrets système.
- **Secure Boot & Révocation** : Signature du chargeur `.efi` pour la chaîne de confiance UEFI, vérification du noyau avant `ExitBootServices`, contrôle de révocation (CRL) et anti-*rollback* (`min_allowed_version`).

### 4.2 Durcissement Noyau, Mémoire & Pilotes
- **Cœur Minimaliste & Isolation Mémoire** : Séparation *Ring 0* / *Ring 3*, pagination matérielle (*x86_64* : PML4→PDPT→PD→PT, `NX/XD` pour *W^X*, `CR0.WP`, `CR4.SMEP`/`SMAP`/`UMIP`, invalidation TLB/`CR3`, pile `IST1` isolée), validation `omni_copy_from_user` aux frontières d'appels système et partage *zero-copy* *Zero-Trust* non exécutable.
- **Isolation Matérielle des Pilotes (`UDAL` & IOMMU)** : Configuration IOMMU par périphérique/fonction PCIe (BDF) pour bloquer les accès DMA non autorisés et isoler les pilotes tiers afin qu'un *crash* ou une faute DMA n'entraîne pas de *Kernel Panic* global.

### 4.3 Tests de Sécurité, Fuzzing & Observabilité
- **Tests & Fuzzing** : Suite de tests unitaires anti-exploit et harnais de *fuzzing* (`tests/test_security_suite.c`, `tests/test_fuzz_security.c`) couvrant `UVFS`, les parseurs binaires 4-OS, `OmniStore`, `Seccomp-Omni`, `OmniMMU` et `OmniIPC`.
- **Observabilité & Audit Protégé** : Journaux `OmniGuard` et `Seccomp-Omni` chaînés **HMAC-SHA256** vérifiables de bout en bout.

---

## 5. Critères d'Acceptation

- Exécution simultanée de processus issus des 4 *personnalités* sans machine virtuelle complète.
- Zéro *Kernel Panic* global lors d'un *crash* ou d'une faute DMA d'un pilote isolé ou d'une application confinée.
- Blocage et journalisation auditée des artefacts invalides/révoqués/*downgradés*, des violations *W^X*, des accès hors *sandbox*, des tentatives de *prefix-confusion* et des connexions réseau interdites.
