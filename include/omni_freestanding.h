#ifndef OMNI_FREESTANDING_H
#define OMNI_FREESTANDING_H

#include <stdint.h>
#include <stddef.h>

#if defined(OMNI_KERNEL_BARE_METAL) || defined(OMNI_FREESTANDING)

static inline void *omni_k_memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c;
    return dst;
}

static inline void *omni_k_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

static inline size_t omni_k_strlen(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n] != '\0') n++;
    return n;
}

static inline int omni_k_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == '\0') return 0;
    }
    return 0;
}

static inline const char *omni_k_strstr(const char *hay, const char *needle) {
    if (!hay || !needle) return NULL;
    size_t nlen = omni_k_strlen(needle);
    if (nlen == 0u) return hay;
    for (size_t i = 0; hay[i] != '\0'; i++) {
        if (omni_k_strncmp(hay + i, needle, nlen) == 0) return hay + i;
    }
    return NULL;
}

#ifndef memset
#define memset omni_k_memset
#endif
#ifndef memcpy
#define memcpy omni_k_memcpy
#endif
#ifndef strlen
#define strlen omni_k_strlen
#endif
#ifndef strncmp
#define strncmp omni_k_strncmp
#endif
#ifndef strstr
#define strstr omni_k_strstr
#endif

#else
#include <string.h>
#endif

#endif /* OMNI_FREESTANDING_H */
