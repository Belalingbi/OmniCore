#ifndef OMNI_TYPES_H
#define OMNI_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define OMNIOS_VERSION_STR   "2.0.0"
#define OMNI_PAGE_SIZE       4096ULL
#define OMNI_PAGE_MASK       (~(OMNI_PAGE_SIZE - 1ULL))
#define OMNI_HASH_DIGEST_LEN 32u
#define OMNI_HASH_HEX_LEN    65u
#define OMNI_MAX_PATH_LEN    256u
#define OMNI_USER_ADDR_MAX   0x00007FFFFFFFFFFFULL

typedef enum {
    PERSONALITY_LINUX = 0,
    PERSONALITY_WINDOWS,
    PERSONALITY_MACOS,
    PERSONALITY_ANDROID,
    PERSONALITY_COUNT
} OmniPersonality;

static inline const char *omni_personality_name(OmniPersonality p) {
    switch (p) {
        case PERSONALITY_LINUX:   return "LINUX";
        case PERSONALITY_WINDOWS: return "WINDOWS";
        case PERSONALITY_MACOS:   return "MACOS";
        case PERSONALITY_ANDROID: return "ANDROID";
        default:                  return "UNKNOWN";
    }
}

static inline bool omni_is_canonical_user_addr(uint64_t addr) {
    return addr <= OMNI_USER_ADDR_MAX;
}

static inline bool omni_is_canonical_addr(uint64_t addr) {
    /* x86_64 48-bit canonical check: bits 63..47 must all be 0 or all 1 */
    uint64_t top = addr >> 47;
    return (top == 0ULL) || (top == 0x1FFFFULL);
}

static inline bool omni_add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a > UINT64_MAX - b) return true;
    if (out) *out = a + b;
    return false;
}

#endif /* OMNI_TYPES_H */
