#include <stdio.h>
#include <string.h>
#include <assert.h>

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

#define TEST_POOL_PAGES 64u

static int test_sha256_and_hmac(void) {
    char hex[OMNI_SHA256_HEX_LEN + 1u];
    /* NIST FIPS 180-4 test vector for "abc" */
    omni_sha256_hex((const uint8_t *)"abc", 3u, hex);
    if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0) {
        printf("[FAIL] SHA-256('abc') mismatch: %s\n", hex);
        return 1;
    }

    /* RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?" */
    char hmac_hex[OMNI_SHA256_HEX_LEN + 1u];
    const char *key = "Jefe";
    const char *msg = "what do ya want for nothing?";
    omni_hmac_sha256_hex((const uint8_t *)key, 4u, (const uint8_t *)msg, strlen(msg), hmac_hex);
    if (strcmp(hmac_hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") != 0) {
        printf("[FAIL] HMAC-SHA256 RFC 4231 mismatch: %s\n", hmac_hex);
        return 1;
    }

    if (!omni_ct_hex_equal(hex, hex, OMNI_SHA256_HEX_LEN) ||
        omni_ct_hex_equal(hex, hmac_hex, OMNI_SHA256_HEX_LEN)) {
        printf("[FAIL] Constant-time compare\n");
        return 1;
    }
    return 0;
}

static int test_pmm_and_mmu_hardening(void) {
    OmniPmmAllocator pmm;
    if (!omni_pmm_init(&pmm, 0x2000000ULL, 128u)) return 1;
    if (!omni_pmm_mark_region(&pmm, 0x2000000ULL, 64ULL * OMNI_PMM_PAGE_SIZE, true)) return 1;

    uint64_t p1 = 0, p2 = 0;
    if (!omni_pmm_alloc_page(&pmm, &p1) || !omni_pmm_alloc_page(&pmm, &p2) || p1 == p2) return 1;
    if (!omni_pmm_free_page(&pmm, p1) || omni_pmm_free_page(&pmm, p1) || pmm.double_free_attempts != 1ULL) {
        printf("[FAIL] PMM double-free protection\n");
        return 1;
    }

    static OmniPageTable pool_a[TEST_POOL_PAGES], pool_b[TEST_POOL_PAGES];
    OmniAddressSpace as_a, as_b;
    omnimmu_as_init(&as_a, 1u, pool_a, TEST_POOL_PAGES);
    omnimmu_as_init(&as_b, 2u, pool_b, TEST_POOL_PAGES);

    /* W^X block */
    if (omnimmu_map_page(&as_a, 0x400000ULL, 0x1000000ULL, OMNI_PROT_RW | OMNI_PROT_RX, true, pool_a, TEST_POOL_PAGES)) {
        printf("[FAIL] MMU allowed RWX\n");
        return 1;
    }

    /* Reject user mapping into kernel half (>= 0x0000800000000000) */
    if (omnimmu_map_page(&as_a, 0xFFFF800000000000ULL, 0x1000000ULL, OMNI_PROT_RW, true, pool_a, TEST_POOL_PAGES)) {
        printf("[FAIL] MMU allowed user mapping in kernel space\n");
        return 1;
    }

    /* Valid user RW mapping + user range verification */
    if (!omnimmu_map_page(&as_a, 0x400000ULL, 0x1000000ULL, OMNI_PROT_RW, true, pool_a, TEST_POOL_PAGES)) {
        printf("[FAIL] MMU valid user RW mapping\n");
        return 1;
    }
    if (!omnimmu_verify_user_range(&as_a, 0x400000ULL, 256u, true)) {
        printf("[FAIL] MMU verify_user_range rejected valid mapped range\n");
        return 1;
    }
    if (omnimmu_verify_user_range(&as_a, 0x400F00ULL, 512u, false)) {
        printf("[FAIL] MMU user_range crossed unmapped page boundary\n");
        return 1;
    }

    /* Ensure per-AS cursor isolation (as_b pool_cursor unaffected by as_a) */
    if (!omnimmu_map_page(&as_b, 0x800000ULL, 0x2000000ULL, OMNI_PROT_RO, true, pool_b, TEST_POOL_PAGES)) {
        printf("[FAIL] MMU mapping on as_b\n");
        return 1;
    }
    if (as_b.pool_cursor != 4u) {
        printf("[FAIL] Per-AS pool cursor unexpected: %zu\n", as_b.pool_cursor);
        return 1;
    }
    return 0;
}

static int test_seccomp_syscall_and_ipc(void) {
    uint8_t key[32] = {0xAA};
    OmniSeccompAuditRing audit;
    OmniSeccompProfile prof;
    seccomp_audit_init(&audit, key, sizeof(key));
    seccomp_profile_init(&prof, 500, "win_app.exe", PERSONALITY_WINDOWS, false, false, true, VIOLATION_KILL_ISOLATE);
    seccomp_add_allowed_volume(&prof, "/Volumes/Drive_C/Users/Shared");

    /* Prefix-confusion attack MUST be blocked */
    if (seccomp_evaluate(&prof, &audit, SYSCALL_CAT_FILE_OPEN,
                         (uintptr_t)"/Volumes/Drive_C/Users/SharedEvil/key.txt", 0) == SECCOMP_DECISION_ALLOW) {
        printf("[FAIL] Seccomp prefix-confusion bypass\n");
        return 1;
    }

    /* Reset isolation for next check */
    prof.isolated = false;
    if (seccomp_evaluate(&prof, &audit, SYSCALL_CAT_FILE_OPEN,
                         (uintptr_t)"/Volumes/Drive_C/Users/Shared/doc.txt", 0) != SECCOMP_DECISION_ALLOW) {
        printf("[FAIL] Seccomp denied valid file\n");
        return 1;
    }

    /* Syscall copy_from_user attack: passing kernel address from Ring 3 must return EFAULT */
    OmniSyscallContext sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.pid = 500;
    sctx.personality = PERSONALITY_LINUX;
    sctx.seccomp = &prof;
    sctx.audit = &audit;

    OmniSyscallRegs regs = {.rax = 1ULL, .rdi = 0xFFFF800000001000ULL, .rsi = 16ULL, .rdx = 0ULL};
    if (omni_syscall_dispatch(&sctx, &regs) != OMNI_ERR_EFAULT || sctx.faults_prevented != 1ULL) {
        printf("[FAIL] Syscall accepted kernel-space pointer from user\n");
        return 1;
    }

    /* Audit chain tamper detection */
    if (!seccomp_verify_audit_chain(&audit)) {
        printf("[FAIL] Valid Seccomp audit chain rejected\n");
        return 1;
    }
    audit.entries[0].pid = 9999;
    if (seccomp_verify_audit_chain(&audit)) {
        printf("[FAIL] Audit tampering went undetected\n");
        return 1;
    }

    /* IPC Zero-Trust Cross-Personality & Non-Exec enforcement */
    static OmniPageTable p1[TEST_POOL_PAGES], p2[TEST_POOL_PAGES];
    OmniAddressSpace a1, a2;
    if (!omnimmu_as_init(&a1, 10u, p1, TEST_POOL_PAGES) ||
        !omnimmu_as_init(&a2, 20u, p2, TEST_POOL_PAGES) ||
        !omnimmu_map_page(&a1, 0x500000ULL, 0x3000000ULL, OMNI_PROT_RW, true, p1, TEST_POOL_PAGES)) {
        printf("[FAIL] IPC test AS setup failed\n");
        return 1;
    }

    OmniIpcBroker ipc;
    omni_ipc_init(&ipc);
    if (omni_ipc_create_channel(&ipc, 1u, 10u, 20u, PERSONALITY_WINDOWS, PERSONALITY_LINUX,
                                false, 0xDEADULL, &a1, 0x500000ULL, &a2, 0x600000ULL,
                                OMNI_PAGE_SIZE, OMNI_PROT_RO, p2, TEST_POOL_PAGES) >= 0) {
        printf("[FAIL] IPC allowed unauthorized cross-personality channel\n");
        return 1;
    }
    if (omni_ipc_create_channel(&ipc, 2u, 10u, 20u, PERSONALITY_LINUX, PERSONALITY_LINUX,
                                false, 0xBEEFULL, &a1, 0x500000ULL, &a2, 0x600000ULL,
                                OMNI_PAGE_SIZE, OMNI_PROT_RX, p2, TEST_POOL_PAGES) >= 0) {
        printf("[FAIL] IPC allowed executable shared region\n");
        return 1;
    }
    if (omni_ipc_create_channel(&ipc, 3u, 10u, 20u, PERSONALITY_LINUX, PERSONALITY_LINUX,
                                false, 0xCAFEULL, &a1, 0x500000ULL, &a2, 0x600000ULL,
                                OMNI_PAGE_SIZE, OMNI_PROT_RO, p2, TEST_POOL_PAGES) < 0) {
        printf("[FAIL] IPC rejected valid same-personality RO channel\n");
        return 1;
    }
    OmniIpcMessage rx;
    if (!omni_ipc_send_zero_copy(&ipc, 3u, 10u, 0xCAFEULL, 0u, 128u, 42u) ||
        omni_ipc_recv(&ipc, 3u, 20u, 0xBADULL, &rx) ||
        !omni_ipc_recv(&ipc, 3u, 20u, 0xCAFEULL, &rx)) {
        printf("[FAIL] IPC capability token enforcement\n");
        return 1;
    }
    return 0;
}

static int test_uvfs_udal_store_and_loaders(void) {
    UvfsManager uvfs;
    uvfs_init(&uvfs);
    uvfs_mount(&uvfs, "/Volumes/Drive_C/", UVFS_FS_NTFS, false, false);
    uvfs_register_file(&uvfs, "/Volumes/Drive_C/Users/Shared/data.txt", 0644u, 100ULL);

    UvfsSandboxContext sb;
    memset(&sb, 0, sizeof(sb));
    sb.pid = 10;
    sb.persona = PERSONALITY_WINDOWS;
    snprintf(sb.allowed_volumes[0], UVFS_MAX_PATH_LEN, "/Volumes/Drive_C/Users/Shared");
    sb.allowed_count = 1u;

    UvfsVNode node;
    if (!uvfs_open_file(&uvfs, &sb, "C:\\Users\\Shared\\DATA.TXT", UVFS_ACCESS_READ, &node)) {
        printf("[FAIL] UVFS valid case-insensitive Windows open\n");
        return 1;
    }
    if (uvfs_open_file(&uvfs, &sb, "C:\\Users\\SharedEvil\\data.txt", UVFS_ACCESS_READ, &node)) {
        printf("[FAIL] UVFS prefix-confusion bypass\n");
        return 1;
    }
    if (uvfs_open_file(&uvfs, &sb, "\\\\.\\PhysicalDrive0", UVFS_ACCESS_READ, &node)) {
        printf("[FAIL] UVFS Win32 device namespace bypass\n");
        return 1;
    }

    /* Virtual Registry per-PID isolation */
    uvfs_vreg_set(&uvfs, 101, "HKCU\\Secret", "TokenABC", false);
    char val[128];
    if (!uvfs_vreg_get(&uvfs, 101, 101, "HKCU\\Secret", val) ||
        uvfs_vreg_get(&uvfs, 102, 101, "HKCU\\Secret", val)) {
        printf("[FAIL] UVFS Virtual Registry cross-PID leak\n");
        return 1;
    }

    /* OmniStore cryptographic HMAC + CRL + anti-rollback */
    OmniKeyRing ring;
    omnistore_keyring_init(&ring);
    uint8_t sec[32] = {0x42};
    omnistore_keyring_add(&ring, "key-v1", sec, false);

    const uint8_t payload[] = "signed_app_payload";
    OmniPackageSpec spec;
    memset(&spec, 0, sizeof(spec));
    snprintf(spec.app_id, sizeof(spec.app_id), "org.omnios.app");
    snprintf(spec.entry_point, sizeof(spec.entry_point), "bin/app.elf");
    spec.package_version = 3u;
    spec.min_allowed_version = 2u;
    snprintf(spec.allowed_volumes[0], OMNISTORE_MAX_PATH_LEN, "/Volumes/LinuxHome/");
    spec.allowed_volume_count = 1u;
    snprintf(spec.signer_key_id, sizeof(spec.signer_key_id), "key-v1");
    omnistore_sign_spec(&ring, &spec, payload, sizeof(payload) - 1u);

    OmniDeployedApp app;
    if (omnistore_verify_and_stage(&ring, &spec, payload, sizeof(payload) - 1u, &app) != OMNISTORE_ERR_NONE) {
        printf("[FAIL] OmniStore valid package rejected\n");
        return 1;
    }

    OmniPackageSpec bad_id = spec;
    snprintf(bad_id.app_id, sizeof(bad_id.app_id), "../../etc");
    if (omnistore_verify_and_stage(&ring, &bad_id, payload, sizeof(payload) - 1u, &app) == OMNISTORE_ERR_NONE) {
        printf("[FAIL] OmniStore accepted traversal app_id\n");
        return 1;
    }

    omnistore_keyring_revoke(&ring, "key-v1");
    if (omnistore_verify_and_stage(&ring, &spec, payload, sizeof(payload) - 1u, &app) != OMNISTORE_ERR_KEY_REVOKED) {
        printf("[FAIL] OmniStore did not enforce key revocation\n");
        return 1;
    }

    /* Binary Loader: Zip-Slip rejection on APK */
    uint8_t bad_apk[128];
    memset(bad_apk, 0, sizeof(bad_apk));
    bad_apk[0] = 'P'; bad_apk[1] = 'K'; bad_apk[2] = 0x03u; bad_apk[3] = 0x04u;
    *(uint16_t *)(bad_apk + 26u) = 14u;
    memcpy(bad_apk + 30u, "../../evil.dex", 14u);
    static OmniPageTable pt[TEST_POOL_PAGES];
    OmniAddressSpace as;
    OmniLoadedImage img;
    omnimmu_as_init(&as, 99u, pt, TEST_POOL_PAGES);
    if (omni_load_universal_binary(bad_apk, sizeof(bad_apk), 0x4000000ULL, &as, pt, TEST_POOL_PAGES, &img)) {
        printf("[FAIL] APK loader accepted Zip-Slip traversal\n");
        return 1;
    }

    /* Multi-ABI Runtime + OmniNet + UDAL IOMMU tests */
    UDALManager udal;
    udal_init(&udal);
    OmniNetStack net;
    omninet_init(&net, &udal, 0x30000000ULL, 0x100000ULL);

    OmniLoadedImage lx_img;
    memset(&lx_img, 0, sizeof(lx_img));
    lx_img.personality = PERSONALITY_LINUX;
    lx_img.kind = OMNI_BIN_ELF64;

    static OmniPageTable abi_pt[TEST_POOL_PAGES];
    OmniAddressSpace abi_as;
    omnimmu_as_init(&abi_as, 501u, abi_pt, TEST_POOL_PAGES);

    OmniAbiProcess proc;
    omni_abi_process_init(&proc, 501, "net_client.elf", &lx_img, &abi_as, abi_pt, TEST_POOL_PAGES,
                          "/Volumes/Drive_C/Users/Shared", true, false);
    OmniSeccompAuditRing abi_audit;
    seccomp_audit_init(&abi_audit, NULL, 0u);

    /* W^X check via ABI mmap */
    if (omni_abi_linux_mmap(&proc, &abi_audit, OMNI_PAGE_SIZE, MEM_FLAG_READ | MEM_FLAG_WRITE | MEM_FLAG_EXEC) != 0ULL) {
        printf("[FAIL] ABI mmap allowed RWX\n");
        return 1;
    }
    /* Reset isolation after W^X test and verify valid RW mmap */
    proc.seccomp.isolated = false;
    if (omni_abi_linux_mmap(&proc, &abi_audit, OMNI_PAGE_SIZE, MEM_FLAG_READ | MEM_FLAG_WRITE) == 0ULL) {
        printf("[FAIL] ABI mmap rejected valid RW\n");
        return 1;
    }

    /* OmniNet SSRF metadata block + valid HTTPS packet framing */
    int sfd = omninet_socket_create(&net, &proc.firewall, OMNINET_PROTO_TCP, 0x0A00020Fu, 50000u);
    uint8_t frame[OMNINET_MAX_MTU];
    size_t flen = 0u;
    if (sfd < 0) {
        printf("[FAIL] OmniNet socket creation\n");
        return 1;
    }
    if (omninet_connect_and_send(&net, &udal, &proc.firewall, sfd, "169.254.169.254", 0xA9FEA9FEu, 80u,
                                 (const uint8_t *)"GET /", 5u, frame, &flen)) {
        printf("[FAIL] OmniNet allowed SSRF metadata IP\n");
        return 1;
    }
    if (!omninet_connect_and_send(&net, &udal, &proc.firewall, sfd, "example.org", 0x5DB8D822u, 443u,
                                  (const uint8_t *)"PING", 4u, frame, &flen) || flen != 32u) {
        printf("[FAIL] OmniNet valid HTTPS TX failed\n");
        return 1;
    }

    return 0;
}

int main(void) {
    int failures = 0;
    failures += test_sha256_and_hmac();
    failures += test_pmm_and_mmu_hardening();
    failures += test_seccomp_syscall_and_ipc();
    failures += test_uvfs_udal_store_and_loaders();

    printf("OmniOS Security & Subsystem Test Suite : %s (failures=%d)\n",
           failures == 0 ? "ALL PASSED" : "FAILED", failures);
    return failures == 0 ? 0 : 1;
}
