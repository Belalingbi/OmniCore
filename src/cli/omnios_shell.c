#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "omni_types.h"
#include "omni_sha256.h"
#include "omni_pmm.h"
#include "omnimmu_paging.h"
#include "omni_sched.h"
#include "omni_ipc.h"
#include "omni_syscall.h"
#include "seccomp_omni.h"
#include "omniguard.h"
#include "omni_firewall.h"
#include "uvfs_manager.h"
#include "udal_iommu.h"
#include "omni_bin_loader.h"
#include "omnistore_pkg.h"
#include "omni_compositor.h"
#include "omni_subsystems_ext.h"
#include "omni_abi_runtime.h"
#include "omni_net_stack.h"

#define PT_POOL_PAGES 32u

typedef struct {
    OmniPmmAllocator pmm;
    OmniScheduler sched;
    OmniIpcBroker ipc;
    OmniSeccompAuditRing seccomp_audit;
    OmniGuardAuditLog omniguard;
    UvfsManager uvfs;
    UDALManager udal;
    OmniCompositor compositor;
    OmniAudioPipeline audio;
    OmniPowerController power;
    OmniBlueManager blue;
    OmniKeyRing keyring;
    OmniNetStack net_stack;
    bool booted;
} OmniSystemRuntime;

static const uint8_t DEMO_AUDIT_KEY[32] = {
    0x4F,0x6D,0x6E,0x69,0x47,0x75,0x61,0x72,0x64,0x48,0x4D,0x41,0x43,0x5F,0x4B,0x65,
    0x79,0x5F,0x32,0x30,0x32,0x36,0x5F,0x53,0x65,0x63,0x75,0x72,0x65,0x4F,0x53,0x21
};

static int mock_driver_init(void) { return 0; }
static int mock_driver_io(const void *data, size_t size) { (void)data; (void)size; return 0; }

static void build_demo_elf64(uint8_t *buf, size_t sz) {
    memset(buf, 0, sz);
    buf[0] = 0x7Fu; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F'; buf[4] = 2u;
    *(uint16_t *)(buf + 16u) = 3u;           /* ET_DYN (PIE/ASLR) */
    *(uint64_t *)(buf + 24u) = 0x401000ULL;
    *(uint64_t *)(buf + 32u) = 64u;
    *(uint16_t *)(buf + 54u) = 56u;
    *(uint16_t *)(buf + 56u) = 1u;
    uint8_t *ph = buf + 64u;
    *(uint32_t *)(ph + 0u)  = 1u;
    *(uint32_t *)(ph + 4u)  = 0x5u; /* R|X */
    *(uint64_t *)(ph + 8u)  = 0x200ULL;
    *(uint64_t *)(ph + 16u) = 0x400000ULL;
    *(uint64_t *)(ph + 32u) = 0x100ULL;
    *(uint64_t *)(ph + 40u) = 0x2000ULL;
}

static void build_demo_pe64(uint8_t *buf, size_t sz) {
    memset(buf, 0, sz);
    *(uint16_t *)(buf + 0x00u) = 0x5A4Du;
    *(uint32_t *)(buf + 0x3Cu) = 0x80u;
    *(uint32_t *)(buf + 0x80u) = 0x00004550u;
    uint8_t *coff = buf + 0x84u;
    *(uint16_t *)(coff + 2u)  = 1u;
    *(uint16_t *)(coff + 16u) = 112u;
    *(uint16_t *)(coff + 18u) = 0x0022u;
    uint8_t *opt = coff + 20u;
    *(uint16_t *)(opt + 0u)  = 0x020Bu;
    *(uint32_t *)(opt + 16u) = 0x1000u;
    *(uint64_t *)(opt + 24u) = 0x140000000ULL;
    *(uint16_t *)(opt + 70u) = 0x0040u; /* DYNAMIC_BASE */
    uint8_t *sh = opt + 112u;
    memcpy(sh, ".text\0\0\0", 8u);
    *(uint32_t *)(sh + 8u)  = 0x1000u;
    *(uint32_t *)(sh + 12u) = 0x1000u;
    *(uint32_t *)(sh + 16u) = 0x200u;
    *(uint32_t *)(sh + 20u) = 0x200u;
    *(uint32_t *)(sh + 36u) = 0x60000000u;
}

static void build_demo_macho64(uint8_t *buf, size_t sz) {
    memset(buf, 0, sz);
    *(uint32_t *)(buf + 0u)  = 0xFEEDFACFu;
    *(uint32_t *)(buf + 16u) = 2u;     /* ncmds */
    *(uint32_t *)(buf + 20u) = 96u;    /* sizeofcmds */
    *(uint32_t *)(buf + 24u) = 0x00200000u; /* MH_PIE */
    uint8_t *lc1 = buf + 32u;
    *(uint32_t *)(lc1 + 0u)  = 0x19u;  /* LC_SEGMENT_64 */
    *(uint32_t *)(lc1 + 4u)  = 72u;
    memcpy(lc1 + 8u, "__TEXT", 6u);
    *(uint64_t *)(lc1 + 24u) = 0x100000000ULL;
    *(uint64_t *)(lc1 + 32u) = 0x4000ULL;
    *(uint64_t *)(lc1 + 40u) = 0ULL;
    *(uint64_t *)(lc1 + 48u) = 0x200ULL;
    *(uint32_t *)(lc1 + 60u) = 0x5u;   /* READ | EXEC */
    uint8_t *lc2 = lc1 + 72u;
    *(uint32_t *)(lc2 + 0u)  = 0x80000028u; /* LC_MAIN */
    *(uint32_t *)(lc2 + 4u)  = 24u;
    *(uint64_t *)(lc2 + 8u)  = 0x1000ULL;
}

static void build_demo_apk(uint8_t *buf, size_t sz) {
    memset(buf, 0, sz);
    buf[0] = 'P'; buf[1] = 'K'; buf[2] = 0x03u; buf[3] = 0x04u;
    *(uint16_t *)(buf + 26u) = 11u;
    memcpy(buf + 30u, "classes.dex", 11u);
}

static void print_banner(void) {
    printf("==========================================================================\n");
    printf("   OmniOS v%s — Meta-Systeme d'Exploitation Universel & Micro-Noyau OmniCore\n", OMNIOS_VERSION_STR);
    printf("   Multi-OS Native ABI: Linux (ELF64) | Windows (PE64) | macOS | Android\n");
    printf("   Security: W^X + SMEP/SMAP + IOMMU + Seccomp-Omni + HMAC-SHA256 Audit\n");
    printf("==========================================================================\n");
}

static void system_boot(OmniSystemRuntime *rt) {
    omni_pmm_init(&rt->pmm, 0x2000000ULL, 1024u);
    omni_pmm_mark_region(&rt->pmm, 0x2000000ULL, 1024ULL * OMNI_PMM_PAGE_SIZE, true);
    omni_sched_init(&rt->sched);
    omni_ipc_init(&rt->ipc);
    seccomp_audit_init(&rt->seccomp_audit, DEMO_AUDIT_KEY, sizeof(DEMO_AUDIT_KEY));
    omniguard_init(&rt->omniguard, DEMO_AUDIT_KEY, sizeof(DEMO_AUDIT_KEY));
    uvfs_init(&rt->uvfs);
    udal_init(&rt->udal);
    omni_compositor_init(&rt->compositor);
    omni_audio_init(&rt->audio);
    omni_power_init(&rt->power, 5000u);
    omni_blue_init(&rt->blue);
    omnistore_keyring_init(&rt->keyring);
    omninet_init(&rt->net_stack, &rt->udal, 0x30000000ULL, 0x100000ULL);

    omnistore_keyring_add(&rt->keyring, "omnios-prod-2026", DEMO_AUDIT_KEY, false);

    uvfs_mount(&rt->uvfs, "/Volumes/Drive_C/", UVFS_FS_NTFS, false, false);
    uvfs_mount(&rt->uvfs, "/Volumes/LinuxHome/", UVFS_FS_EXT4, true, false);
    uvfs_mount(&rt->uvfs, "/Volumes/MacData/", UVFS_FS_APFS, false, false);
    uvfs_mount(&rt->uvfs, "/System/", UVFS_FS_VIRTUAL, true, true);
    uvfs_register_file(&rt->uvfs, "/Volumes/Drive_C/Users/Shared/report.docx", 0644u, 8192ULL);
    uvfs_register_file(&rt->uvfs, "/Volumes/LinuxHome/dev/main.c", 0644u, 2048ULL);

    int aud_id = udal_register_isolated_driver(
        &rt->udal, "OmniAudio-PCIe", UDAL_CLASS_AUDIO,
        (UDALPcieBdf){0, 0x1F, 3}, 0x20000000ULL, 0x100000ULL,
        mock_driver_init, mock_driver_io);
    udal_bind_interrupt(&rt->udal, 42u, IRQ_TYPE_MSI, aud_id, true);

    uint8_t bt_key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    omni_blue_pair_global(&rt->blue, "AA:BB:CC:DD:EE:FF",
                          BT_PROFILE_HID | BT_PROFILE_A2DP | BT_PROFILE_GATT, bt_key);

    omniguard_log_event(&rt->omniguard, OMNI_SEV_INFO, 0, PERSONALITY_LINUX,
                        "OMNIBOOT", "KERNEL_VERIFIED", "BOOT_OK",
                        "OmniCore booted with W^X, NXE, SMEP/SMAP & HMAC-SHA256 audit");
    rt->booted = true;
}

static void run_full_demo(OmniSystemRuntime *rt) {
    if (!rt->booted) system_boot(rt);

    printf("\n[1/5] Chargement simultane de 4 ecosystemes sur OmniCore + OmniMMU...\n");
    uint8_t bin_buf[2048];
    static OmniPageTable pools[4][PT_POOL_PAGES];
    OmniAddressSpace as_list[4];
    OmniLoadedImage imgs[4];

    for (int i = 0; i < 4; i++) {
        omnimmu_as_init(&as_list[i], (uint32_t)(100 + i), pools[i], PT_POOL_PAGES);
    }

    build_demo_elf64(bin_buf, sizeof(bin_buf));
    omni_load_universal_binary(bin_buf, sizeof(bin_buf), 0x10000000ULL, &as_list[0], pools[0], PT_POOL_PAGES, &imgs[0]);

    build_demo_pe64(bin_buf, sizeof(bin_buf));
    omni_load_universal_binary(bin_buf, sizeof(bin_buf), 0x11000000ULL, &as_list[1], pools[1], PT_POOL_PAGES, &imgs[1]);

    build_demo_macho64(bin_buf, sizeof(bin_buf));
    omni_load_universal_binary(bin_buf, sizeof(bin_buf), 0x12000000ULL, &as_list[2], pools[2], PT_POOL_PAGES, &imgs[2]);

    build_demo_apk(bin_buf, sizeof(bin_buf));
    omni_load_universal_binary(bin_buf, sizeof(bin_buf), 0x13000000ULL, &as_list[3], pools[3], PT_POOL_PAGES, &imgs[3]);

    const char *names[4] = {"editor.elf", "office_win64.exe", "studio_mac.app", "mobile_app.apk"};
    OmniSurfaceBridgeType bridges[4] = {BRIDGE_WAYLAND_X11, BRIDGE_GDI_DIRECTX, BRIDGE_CORE_ANIMATION, BRIDGE_SURFACE_FLINGER};

    for (int i = 0; i < 4; i++) {
        uint32_t sid = 0;
        omni_sched_add_task(&rt->sched, (uint32_t)(1001 + i), names[i], imgs[i].personality,
                            imgs[i].entry_point, 0x7FFF0000ULL - (uint64_t)i * 0x10000ULL,
                            as_list[i].cr3_phys, 2u);
        omni_compositor_submit_surface(&rt->compositor, 1001 + i, imgs[i].personality,
                                       bridges[i], 0xA0000000ULL + (uint64_t)i, 1280u, 720u, &sid);
        printf("  -> PID=%d %-18s | %-20s | Entry=0x%llx | Surface=#%u (Zero-Copy)\n",
               1001 + i, names[i], omni_binary_kind_name(imgs[i].kind),
               (unsigned long long)imgs[i].entry_point, sid);
    }

    uint64_t sim_cr3 = 0ULL;
    for (int t = 0; t < 8; t++) {
        omni_sched_tick(&rt->sched, &sim_cr3);
    }
    printf("  -> Ordonnanceur Round-Robin : %llu ticks, %llu context switches.\n",
           (unsigned long long)rt->sched.timer_ticks,
           (unsigned long long)rt->sched.context_switches);

    printf("\n[2/5] Verification cryptographique OmniStore (.omni) & Deploiement...\n");
    const uint8_t pkg_payload[] = "OmniStore_Verified_Win64_Payload_v2";
    OmniPackageSpec spec;
    memset(&spec, 0, sizeof(spec));
    snprintf(spec.app_id, sizeof(spec.app_id), "org.belalingbi.office");
    snprintf(spec.entry_point, sizeof(spec.entry_point), "bin/office_win64.exe");
    spec.personality = PERSONALITY_WINDOWS;
    spec.package_version = 5u;
    spec.min_allowed_version = 4u;
    snprintf(spec.allowed_volumes[0], OMNISTORE_MAX_PATH_LEN, "/Volumes/Drive_C/Users/Shared/");
    spec.allowed_volume_count = 1u;
    spec.wx_enforced = true;
    spec.registry_isolation = true;
    spec.on_violation = OMNISTORE_VIOLATION_KILL_ISOLATE;
    snprintf(spec.signer_key_id, sizeof(spec.signer_key_id), "omnios-prod-2026");
    omnistore_sign_spec(&rt->keyring, &spec, pkg_payload, sizeof(pkg_payload) - 1u);

    OmniDeployedApp deployed;
    OmniStoreStatus st = omnistore_verify_and_stage(&rt->keyring, &spec, pkg_payload, sizeof(pkg_payload) - 1u, &deployed);
    printf("  -> Paquet '%s' : %s (entry=%s)\n",
           spec.app_id, omnistore_status_str(st), deployed.resolved_entry_path);

    printf("\n[3/5] Simulation d'attaques & Defenses Cybersecurite actives...\n");
    OmniSeccompProfile win_prof;
    seccomp_profile_init(&win_prof, 1002, "office_win64.exe", PERSONALITY_WINDOWS,
                         false, false, true, VIOLATION_KILL_ISOLATE);
    seccomp_add_allowed_volume(&win_prof, "/Volumes/Drive_C/Users/Shared");

    OmniSeccompDecision d_bypass = seccomp_evaluate(
        &win_prof, &rt->seccomp_audit, SYSCALL_CAT_FILE_OPEN,
        (uintptr_t)"/Volumes/Drive_C/Users/SharedEvil/secret.key", 0);
    OmniSeccompDecision d_trav = seccomp_evaluate(
        &win_prof, &rt->seccomp_audit, SYSCALL_CAT_FILE_OPEN,
        (uintptr_t)"/Volumes/Drive_C/Users/Shared/../../etc/shadow", 0);
    OmniSeccompDecision d_rwx = seccomp_evaluate(
        &win_prof, &rt->seccomp_audit, SYSCALL_CAT_MEM_MAP,
        4096ULL, MEM_FLAG_READ | MEM_FLAG_WRITE | MEM_FLAG_EXEC);
    seccomp_apply_decision(&win_prof, d_rwx);

    int cross_ipc = omni_ipc_create_channel(
        &rt->ipc, 99u, 1002u, 1001u,
        PERSONALITY_WINDOWS, PERSONALITY_LINUX,
        false, 0x1234ULL, &as_list[1], 0x140001000ULL, &as_list[0], 0x400000ULL,
        OMNIMMU_PAGE_SIZE, OMNI_PROT_RO, pools[0], PT_POOL_PAGES);

    bool dma_blocked = !udal_validate_and_io(&rt->udal, 200, 0x00010000ULL, "evil_dma", 8u);

    OmniNetAppPolicy fw;
    omnifw_policy_init(&fw, 1002, PERSONALITY_WINDOWS, false, false, 65536ULL);
    bool c2_blocked = !omnifw_evaluate_egress(&fw, "evil-c2.example", 4444u, false, 512u);

    printf("  -> Prefix-confusion '/Users/SharedEvil' : %s\n",
           d_bypass != SECCOMP_DECISION_ALLOW ? "BLOQUE" : "FAIL");
    printf("  -> Path traversal '..'                 : %s\n",
           d_trav != SECCOMP_DECISION_ALLOW ? "BLOQUE" : "FAIL");
    printf("  -> Injection memoire RWX (W^X)         : %s (isolated=%s)\n",
           d_rwx == SECCOMP_DECISION_KILL_ISOLATE ? "BLOQUE + ISOLE" : "FAIL",
           win_prof.isolated ? "true" : "false");
    printf("  -> Pivot inter-OS Windows->Linux IPC   : %s\n",
           cross_ipc < 0 ? "BLOQUE (Zero-Trust)" : "FAIL");
    printf("  -> Attaque DMA hors domaine IOMMU      : %s (restarts=%u)\n",
           dma_blocked ? "BLOQUE + PILOTE REDEMARRE" : "FAIL",
           rt->udal.drivers[0].restart_count);
    printf("  -> Exfiltration reseau / C2            : %s\n",
           c2_blocked ? "BLOQUE (OmniFirewall)" : "FAIL");

    printf("\n[4/5] Execution reelle des 4 ABI & Services Unifies (OmniNet, Audio, Power, Blue)...\n");
    static OmniAbiProcess abi_procs[4];
    const char *vols[4] = {
        "/Volumes/LinuxHome",
        "/Volumes/Drive_C/Users/Shared",
        "/Volumes/MacData",
        "/Volumes/AndroidData"
    };
    for (int i = 0; i < 4; i++) {
        omni_abi_process_init(&abi_procs[i], 1001 + i, names[i], &imgs[i],
                              &as_list[i], pools[i], PT_POOL_PAGES, vols[i],
                              (i == 0), (i == 2));
    }
    int64_t lx_fd = omni_abi_linux_openat(&abi_procs[0], &rt->uvfs, &rt->seccomp_audit,
                                          "/Volumes/LinuxHome/dev/main.c", UVFS_ACCESS_READ);
    uint64_t lx_va = omni_abi_linux_mmap(&abi_procs[0], &rt->seccomp_audit, OMNI_PAGE_SIZE, MEM_FLAG_READ | MEM_FLAG_WRITE);
    uint32_t win_h = omni_abi_win_create_file(&abi_procs[1], &rt->uvfs, &rt->seccomp_audit,
                                              "C:\\Users\\Shared\\report.docx", UVFS_ACCESS_READ);
    omni_abi_win_reg_set(&abi_procs[1], &rt->uvfs, "HKCU\\Software\\OmniApp\\Lang", "fr-FR");
    uint32_t mac_port = omni_abi_mach_port_allocate(&abi_procs[2], "com.apple.windowserver");
    bool mac_ipc_ok = omni_abi_mach_msg_send(&abi_procs[2], &rt->seccomp_audit, mac_port, 256u);
    uint32_t droid_b = omni_abi_binder_open_channel(&abi_procs[3], "SurfaceFlinger");
    bool droid_ok = omni_abi_binder_transact(&abi_procs[3], &rt->seccomp_audit, droid_b, 1u, 512u);

    int sock = omninet_socket_create(&rt->net_stack, &abi_procs[0].firewall, OMNINET_PROTO_TCP, 0x0A00020Fu, 45000u);
    uint8_t tx_frame[OMNINET_MAX_MTU];
    size_t tx_len = 0u;
    bool net_ok = omninet_connect_and_send(&rt->net_stack, &rt->udal, &abi_procs[0].firewall,
                                           sock, "api.omnios.org", 0x5DB8D822u, 443u,
                                           (const uint8_t *)"HELLO_OMNI", 10u, tx_frame, &tx_len);

    omni_audio_push_zero_copy(&rt->audio, AUDIO_API_WASAPI, 1024u);
    omni_audio_push_zero_copy(&rt->audio, AUDIO_API_ALSA, 1024u);
    uint32_t mixed = omni_audio_rt_mix_tick(&rt->audio);
    bool wl_denied = !omni_power_request_wakelock(&rt->power, 1004, 30000u);
    bool hid_denied = !omni_blue_route_profile(&rt->blue, "AA:BB:CC:DD:EE:FF", PERSONALITY_ANDROID, BT_PROFILE_HID, false);
    printf("  -> Linux fd=%lld mmap=0x%llx | Win HANDLE=0x%X | macOS port=0x%X (%s) | Android binder=0x%X (%s)\n",
           (long long)lx_fd, (unsigned long long)lx_va, win_h, mac_port, mac_ipc_ok ? "OK" : "ERR",
           droid_b, droid_ok ? "OK" : "ERR");
    printf("  -> OmniNet TX=%s (%zu B, IOMMU-guarded) | Audio=%u | Power=%s | Blue=%s\n",
           net_ok ? "OK" : "BLOCKED", tx_len, mixed, wl_denied ? "GUARDED" : "FAIL", hid_denied ? "GUARDED" : "FAIL");

    printf("\n[5/5] Verification integrite cryptographique des journaux d'audit...\n");
    printf("  -> Seccomp-Omni HMAC-SHA256 Chain : %s (%zu entrees)\n",
           seccomp_verify_audit_chain(&rt->seccomp_audit) ? "VALIDE" : "COMPROMISE",
           rt->seccomp_audit.count);
    printf("  -> OmniGuard HMAC-SHA256 Chain    : %s (%zu entrees)\n",
           omniguard_verify_audit_chain(&rt->omniguard) ? "VALIDE" : "COMPROMISE",
           rt->omniguard.count);
}

static int inspect_binary_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "[OmniOS] Impossible d'ouvrir '%s'\n", path);
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 16 * 1024 * 1024) {
        fclose(f);
        fprintf(stderr, "[OmniOS] Taille binaire invalide (%ld octets)\n", sz);
        return 1;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return 1; }
    size_t rd = fread(buf, 1u, (size_t)sz, f);
    fclose(f);

    char sha[OMNI_HASH_HEX_LEN];
    omni_sha256_hex(buf, rd, sha);
    OmniBinaryKind kind = omni_detect_binary_kind(buf, rd);
    printf("[OmniLoader] Fichier : %s (%zu octets)\n", path, rd);
    printf("  SHA-256 : %s\n", sha);
    printf("  Format  : %s\n", omni_binary_kind_name(kind));

    static OmniPageTable pool[PT_POOL_PAGES];
    OmniAddressSpace as;
    OmniLoadedImage img;
    omnimmu_as_init(&as, 777u, pool, PT_POOL_PAGES);
    bool ok = omni_load_universal_binary(buf, rd, 0x20000000ULL, &as, pool, PT_POOL_PAGES, &img);
    printf("  Validation W^X & Sandbox : %s\n", ok ? "ACCEPTE" : "REJETE / NON SUPPORT");
    if (ok) {
        printf("  Personnalite : %s | Entry=0x%llx | Segments=%zu | ASLR/PIE=%s\n",
               omni_personality_name(img.personality),
               (unsigned long long)img.entry_point,
               img.segment_count,
               img.pie_or_aslr_capable ? "OUI" : "NON");
    }
    free(buf);
    return ok ? 0 : 1;
}

static void interactive_shell(OmniSystemRuntime *rt) {
    char line[256];
    print_banner();
    system_boot(rt);
    printf("Tapez 'help' pour la liste des commandes.\n");

    for (;;) {
        printf("omnios> ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        size_t len = strlen(line);
        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0u) continue;

        if (strcmp(line, "exit") == 0 || strcmp(line, "quit") == 0) {
            break;
        } else if (strcmp(line, "help") == 0) {
            printf("Commandes : demo | ps | audit | uvfs <win|linux|mac> <chemin> | inspect <fichier> | status | exit\n");
        } else if (strcmp(line, "demo") == 0) {
            run_full_demo(rt);
        } else if (strcmp(line, "ps") == 0) {
            printf("Taches actives (%zu) :\n", rt->sched.task_count);
            for (size_t i = 0; i < rt->sched.task_count; i++) {
                const OmniTask *t = &rt->sched.tasks[i];
                printf("  TID=%-5u %-18s Persona=%-8s State=%d Ticks=%llu\n",
                       t->tid, t->name, omni_personality_name(t->personality),
                       (int)t->state, (unsigned long long)t->total_ticks);
            }
        } else if (strcmp(line, "audit") == 0) {
            printf("OmniGuard Chain : %s (%zu entrees)\n",
                   omniguard_verify_audit_chain(&rt->omniguard) ? "VALIDE" : "COMPROMISE",
                   rt->omniguard.count);
            printf("Seccomp Chain   : %s (%zu entrees)\n",
                   seccomp_verify_audit_chain(&rt->seccomp_audit) ? "VALIDE" : "COMPROMISE",
                   rt->seccomp_audit.count);
        } else if (strcmp(line, "status") == 0) {
            printf("OmniOS v%s | Tasks=%zu | Surfaces=%zu | DMA_Blocks=%llu | CrossPersonaBlocks=%llu\n",
                   OMNIOS_VERSION_STR, rt->sched.task_count, rt->compositor.surface_count,
                   (unsigned long long)rt->udal.total_dma_blocks,
                   (unsigned long long)rt->ipc.cross_persona_blocks);
        } else if (strncmp(line, "inspect ", 8) == 0) {
            inspect_binary_file(line + 8);
        } else if (strncmp(line, "uvfs ", 5) == 0) {
            char pstr[32], raw[192], out[UVFS_MAX_PATH_LEN];
            if (sscanf(line + 5, "%31s %191s", pstr, raw) == 2) {
                OmniPersonality p = PERSONALITY_LINUX;
                if (strcmp(pstr, "win") == 0) p = PERSONALITY_WINDOWS;
                else if (strcmp(pstr, "mac") == 0) p = PERSONALITY_MACOS;
                UvfsFsType fst;
                if (uvfs_normalize_path(&rt->uvfs, p, raw, out, &fst)) {
                    printf("  UVFS Canonical : %s\n", out);
                } else {
                    printf("  [BLOQUE] Chemin invalide ou path traversal detecte !\n");
                }
            }
        } else {
            printf("Commande inconnue. Tapez 'help'.\n");
        }
    }
}

int main(int argc, char **argv) {
    OmniSystemRuntime *rt = (OmniSystemRuntime *)calloc(1u, sizeof(OmniSystemRuntime));
    if (!rt) return 1;

    if (argc >= 2 && strcmp(argv[1], "--demo") == 0) {
        print_banner();
        run_full_demo(rt);
        free(rt);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--inspect") == 0) {
        int rc = inspect_binary_file(argv[2]);
        free(rt);
        return rc;
    }

    interactive_shell(rt);
    free(rt);
    return 0;
}
