#include "omni_sha256.h"
#include "omni_freestanding.h"

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(OmniSha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16u; i++) {
        w[i] = ((uint32_t)block[i * 4u] << 24) |
               ((uint32_t)block[i * 4u + 1u] << 16) |
               ((uint32_t)block[i * 4u + 2u] << 8) |
               ((uint32_t)block[i * 4u + 3u]);
    }
    for (size_t i = 16u; i < 64u; i++) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (size_t i = 0; i < 64u; i++) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
    omni_secure_zero(w, sizeof(w));
}

void omni_sha256_init(OmniSha256Ctx *ctx) {
    if (!ctx) return;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bit_count = 0ULL;
    ctx->buffer_len = 0u;
}

void omni_sha256_update(OmniSha256Ctx *ctx, const uint8_t *data, size_t len) {
    if (!ctx || (!data && len > 0u)) return;

    for (size_t i = 0; i < len; i++) {
        ctx->buffer[ctx->buffer_len++] = data[i];
        ctx->bit_count += 8ULL;
        if (ctx->buffer_len == OMNI_SHA256_BLOCK_SIZE) {
            sha256_transform(ctx, ctx->buffer);
            ctx->buffer_len = 0u;
        }
    }
}

void omni_sha256_final(OmniSha256Ctx *ctx, uint8_t out_digest[OMNI_SHA256_DIGEST_SIZE]) {
    if (!ctx || !out_digest) return;

    uint64_t total_bits = ctx->bit_count;
    ctx->buffer[ctx->buffer_len++] = 0x80u;
    if (ctx->buffer_len > 56u) {
        while (ctx->buffer_len < 64u) {
            ctx->buffer[ctx->buffer_len++] = 0x00u;
        }
        sha256_transform(ctx, ctx->buffer);
        ctx->buffer_len = 0u;
    }
    while (ctx->buffer_len < 56u) {
        ctx->buffer[ctx->buffer_len++] = 0x00u;
    }
    for (int shift = 56; shift >= 0; shift -= 8) {
        ctx->buffer[ctx->buffer_len++] = (uint8_t)((total_bits >> shift) & 0xFFu);
    }
    sha256_transform(ctx, ctx->buffer);

    for (size_t i = 0; i < 8u; i++) {
        out_digest[i * 4u + 0u] = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        out_digest[i * 4u + 1u] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        out_digest[i * 4u + 2u] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
        out_digest[i * 4u + 3u] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
    omni_secure_zero(ctx, sizeof(*ctx));
}

void omni_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[OMNI_SHA256_DIGEST_SIZE]) {
    OmniSha256Ctx ctx;
    omni_sha256_init(&ctx);
    if (data && len > 0u) {
        omni_sha256_update(&ctx, data, len);
    }
    omni_sha256_final(&ctx, out_digest);
}

void omni_sha256_digest_to_hex(const uint8_t digest[OMNI_SHA256_DIGEST_SIZE], char out_hex[OMNI_SHA256_HEX_LEN + 1u]) {
    static const char hex[] = "0123456789abcdef";
    if (!digest || !out_hex) return;
    for (size_t i = 0; i < OMNI_SHA256_DIGEST_SIZE; i++) {
        out_hex[i * 2u]      = hex[(digest[i] >> 4) & 0x0Fu];
        out_hex[i * 2u + 1u] = hex[digest[i] & 0x0Fu];
    }
    out_hex[OMNI_SHA256_HEX_LEN] = '\0';
}

void omni_sha256_hex(const uint8_t *data, size_t len, char out_hex[OMNI_SHA256_HEX_LEN + 1u]) {
    uint8_t digest[OMNI_SHA256_DIGEST_SIZE];
    omni_sha256_bytes(data, len, digest);
    omni_sha256_digest_to_hex(digest, out_hex);
    omni_secure_zero(digest, sizeof(digest));
}

void omni_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t out_mac[OMNI_SHA256_DIGEST_SIZE]
) {
    if (!out_mac) return;
    uint8_t k_pad[OMNI_SHA256_BLOCK_SIZE];
    uint8_t ipad[OMNI_SHA256_BLOCK_SIZE];
    uint8_t opad[OMNI_SHA256_BLOCK_SIZE];
    uint8_t inner_digest[OMNI_SHA256_DIGEST_SIZE];

    memset(k_pad, 0, sizeof(k_pad));
    if (key && key_len > 0u) {
        if (key_len > OMNI_SHA256_BLOCK_SIZE) {
            omni_sha256_bytes(key, key_len, k_pad);
        } else {
            memcpy(k_pad, key, key_len);
        }
    }

    for (size_t i = 0; i < OMNI_SHA256_BLOCK_SIZE; i++) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5Cu);
    }

    OmniSha256Ctx ctx;
    omni_sha256_init(&ctx);
    omni_sha256_update(&ctx, ipad, sizeof(ipad));
    if (data && data_len > 0u) {
        omni_sha256_update(&ctx, data, data_len);
    }
    omni_sha256_final(&ctx, inner_digest);

    omni_sha256_init(&ctx);
    omni_sha256_update(&ctx, opad, sizeof(opad));
    omni_sha256_update(&ctx, inner_digest, sizeof(inner_digest));
    omni_sha256_final(&ctx, out_mac);

    omni_secure_zero(k_pad, sizeof(k_pad));
    omni_secure_zero(ipad, sizeof(ipad));
    omni_secure_zero(opad, sizeof(opad));
    omni_secure_zero(inner_digest, sizeof(inner_digest));
}

void omni_hmac_sha256_hex(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    char out_hex[OMNI_SHA256_HEX_LEN + 1u]
) {
    uint8_t mac[OMNI_SHA256_DIGEST_SIZE];
    omni_hmac_sha256(key, key_len, data, data_len, mac);
    omni_sha256_digest_to_hex(mac, out_hex);
    omni_secure_zero(mac, sizeof(mac));
}

bool omni_ct_equal(const void *a, const void *b, size_t len) {
    if (!a || !b) return false;
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0u;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0u;
}

bool omni_ct_hex_equal(const char *a, const char *b, size_t hex_len) {
    if (!a || !b) return false;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != hex_len || lb != hex_len) return false;
    return omni_ct_equal(a, b, hex_len);
}

void omni_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0u;
    }
}
