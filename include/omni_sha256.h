#ifndef OMNI_SHA256_H
#define OMNI_SHA256_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define OMNI_SHA256_BLOCK_SIZE  64u
#define OMNI_SHA256_DIGEST_SIZE 32u
#define OMNI_SHA256_HEX_LEN     64u

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t  buffer[OMNI_SHA256_BLOCK_SIZE];
    size_t   buffer_len;
} OmniSha256Ctx;

void omni_sha256_init(OmniSha256Ctx *ctx);
void omni_sha256_update(OmniSha256Ctx *ctx, const uint8_t *data, size_t len);
void omni_sha256_final(OmniSha256Ctx *ctx, uint8_t out_digest[OMNI_SHA256_DIGEST_SIZE]);

void omni_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[OMNI_SHA256_DIGEST_SIZE]);
void omni_sha256_digest_to_hex(const uint8_t digest[OMNI_SHA256_DIGEST_SIZE], char out_hex[OMNI_SHA256_HEX_LEN + 1u]);
void omni_sha256_hex(const uint8_t *data, size_t len, char out_hex[OMNI_SHA256_HEX_LEN + 1u]);

/* RFC 2104 HMAC-SHA256 for authenticated audit logs, boot, and .omni manifests */
void omni_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t out_mac[OMNI_SHA256_DIGEST_SIZE]
);
void omni_hmac_sha256_hex(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    char out_hex[OMNI_SHA256_HEX_LEN + 1u]
);

/* Constant-time memory comparison (mitigates timing side-channel attacks) */
bool omni_ct_equal(const void *a, const void *b, size_t len);
bool omni_ct_hex_equal(const char *a, const char *b, size_t hex_len);

/* Zero sensitive memory without compiler dead-store elimination */
void omni_secure_zero(void *ptr, size_t len);

#endif /* OMNI_SHA256_H */
