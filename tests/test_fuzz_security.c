#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "omni_bin_loader.h"
#include "uvfs_manager.h"
#include "omnistore_pkg.h"
#include "omni_ipc.h"

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

int main(void) {
    uint32_t rng = 0x20261202u;
    static OmniPageTable pool[32];
    OmniAddressSpace as;
    OmniLoadedImage img;
    uint8_t fuzz_buf[512];

    /* 1. Fuzz universal binary loader with 1000 mutated ELF/PE/Mach-O/APK headers */
    int loader_accepted = 0;
    for (int iter = 0; iter < 1000; iter++) {
        for (size_t i = 0; i < sizeof(fuzz_buf); i += 4u) {
            uint32_t r = xorshift32(&rng);
            memcpy(fuzz_buf + i, &r, 4u);
        }
        /* Periodically inject valid magic prefixes with fuzzed headers */
        if (iter % 4 == 0) {
            fuzz_buf[0] = 0x7Fu; fuzz_buf[1] = 'E'; fuzz_buf[2] = 'L'; fuzz_buf[3] = 'F'; fuzz_buf[4] = 2u;
        } else if (iter % 4 == 1) {
            fuzz_buf[0] = 'M'; fuzz_buf[1] = 'Z';
        } else if (iter % 4 == 2) {
            uint32_t m = 0xFEEDFACFu;
            memcpy(fuzz_buf, &m, 4u);
        } else {
            fuzz_buf[0] = 'P'; fuzz_buf[1] = 'K'; fuzz_buf[2] = 0x03u; fuzz_buf[3] = 0x04u;
        }
        omnimmu_as_init(&as, 800u, pool, 32u);
        if (omni_load_universal_binary(fuzz_buf, sizeof(fuzz_buf), 0x5000000ULL, &as, pool, 32u, &img)) {
            loader_accepted++;
        }
    }

    /* 2. Fuzz UVFS path traversal & normalization */
    UvfsManager uvfs;
    uvfs_init(&uvfs);
    uvfs_mount(&uvfs, "/Volumes/Drive_C/", UVFS_FS_NTFS, false, false);
    const char *attack_paths[] = {
        "../../etc/passwd",
        "C:\\Users\\Shared\\..\\..\\System32\\cmd.exe",
        "/Volumes/Drive_C/Users/SharedEvil/loot.db",
        "\\\\.\\PhysicalDrive0",
        "\\\\?\\C:\\Windows\\System32",
        "/Volumes/Drive_C/\x07control/bad",
        ""
    };
    UvfsSandboxContext sb;
    memset(&sb, 0, sizeof(sb));
    sb.pid = 77;
    sb.persona = PERSONALITY_WINDOWS;
    snprintf(sb.allowed_volumes[0], UVFS_MAX_PATH_LEN, "/Volumes/Drive_C/Users/Shared");
    sb.allowed_count = 1u;

    int uvfs_blocked = 0;
    size_t num_attacks = sizeof(attack_paths) / sizeof(attack_paths[0]);
    for (size_t i = 0; i < num_attacks; i++) {
        if (!uvfs_open_file(&uvfs, &sb, attack_paths[i], UVFS_ACCESS_READ, NULL)) {
            uvfs_blocked++;
        }
    }

    printf("OmniOS Fuzzing Harness : BinaryFuzz(1000 iters, crash=0, accepted=%d) | UVFS_AttacksBlocked=%d/%zu\n",
           loader_accepted, uvfs_blocked, num_attacks);
    return (uvfs_blocked == (int)num_attacks) ? 0 : 1;
}
