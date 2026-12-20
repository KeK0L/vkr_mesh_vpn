#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

static const uint8_t PI[256] = {
    0xFC, 0xEE, 0xDD, 0x11, 0xCF, 0x6E, 0x31, 0x16, 0xFB, 0xC4, 0xFA, 0xDA, 0x23, 0xC5, 0x04, 0x4D,
    0xE9, 0x77, 0xF0, 0xDB, 0x93, 0x2E, 0x99, 0xBA, 0x17, 0x36, 0xF1, 0xBB, 0x14, 0xCD, 0x5F, 0xC1,
    0xF9, 0x18, 0x65, 0x5A, 0xE2, 0x5C, 0xEF, 0x21, 0x81, 0x1C, 0x3C, 0x42, 0x8B, 0x01, 0x8E, 0x4F,
    0x05, 0x84, 0x02, 0xAE, 0xE3, 0x6A, 0x8F, 0xA0, 0x06, 0x0B, 0xED, 0x98, 0x7F, 0xD4, 0xD3, 0x1F,
    0xEB, 0x34, 0x2C, 0x51, 0xEA, 0xC8, 0x48, 0xAB, 0xF2, 0x2A, 0x68, 0xA2, 0xFD, 0x3A, 0xCE, 0xCC,
    0xB5, 0x70, 0x0E, 0x56, 0x08, 0x0C, 0x76, 0x12, 0xBF, 0x72, 0x13, 0x47, 0x9C, 0xB7, 0x5D, 0x87,
    0x15, 0xA1, 0x96, 0x29, 0x10, 0x7B, 0x9A, 0xC7, 0xF3, 0x91, 0x78, 0x6F, 0x9D, 0x9E, 0xB2, 0xB1,
    0x32, 0x75, 0x19, 0x3D, 0xFF, 0x35, 0x8A, 0x7E, 0x6D, 0x54, 0xC6, 0x80, 0xC3, 0xBD, 0x0D, 0x57,
    0xDF, 0xF5, 0x24, 0xA9, 0x3E, 0xA8, 0x43, 0xC9, 0xD7, 0x79, 0xD6, 0xF6, 0x7C, 0x22, 0xB9, 0x03,
    0xE0, 0x0F, 0xEC, 0xDE, 0x7A, 0x94, 0xB0, 0xBC, 0xDC, 0xE8, 0x28, 0x50, 0x4E, 0x33, 0x0A, 0x4A,
    0xA7, 0x97, 0x60, 0x73, 0x1E, 0x00, 0x62, 0x44, 0x1A, 0xB8, 0x38, 0x82, 0x64, 0x9F, 0x26, 0x41,
    0xAD, 0x45, 0x46, 0x92, 0x27, 0x5E, 0x55, 0x2F, 0x8C, 0xA3, 0xA5, 0x7D, 0x69, 0xD5, 0x95, 0x3B,
    0x07, 0x58, 0xB3, 0x40, 0x86, 0xAC, 0x1D, 0xF7, 0x30, 0x37, 0x6B, 0xE4, 0x88, 0xD9, 0xE7, 0x89,
    0xE1, 0x1B, 0x83, 0x49, 0x4C, 0x3F, 0xF8, 0xFE, 0x8D, 0x53, 0xAA, 0x90, 0xCA, 0xD8, 0x85, 0x61,
    0x20, 0x71, 0x67, 0xA4, 0x2D, 0x2B, 0x09, 0x5B, 0xCB, 0x9B, 0x25, 0xD0, 0xBE, 0xE5, 0x6C, 0x52,
    0x59, 0xA6, 0x74, 0xD2, 0xE6, 0xF4, 0xB4, 0xC0, 0xD1, 0x66, 0xAF, 0xC2, 0x39, 0x4B, 0x63, 0xB6
};

static const uint8_t L_VEC[16] = {
    0x94, 0x20, 0x85, 0x10, 0xC2, 0xC0, 0x01, 0xFB,
    0x01, 0xC0, 0xC2, 0x10, 0x85, 0x20, 0x94, 0x01
};

typedef struct {
    uint64_t lo;
    uint64_t hi;
} u128_t;

static u128_t LS_TABLE[16][256];
static int TABLES_READY = 0;

static uint8_t gf_mul_raw(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) {
            p ^= a;
        }
        uint8_t hi = a & 0x80;
        a <<= 1;
        if (hi) {
            a ^= 0xC3;
        }
        b >>= 1;
    }
    return p;
}

static void r_transform_bytes(uint8_t b[16]) {
    const uint8_t last = b[15];
    for (int i = 15; i > 0; i--) {
        b[i] = b[i - 1];
    }
    b[0] = last;

    uint8_t tmp = 0;
    for (int i = 0; i < 16; i++) {
        tmp ^= gf_mul_raw(b[i], L_VEC[15 - i]);
    }
    b[0] = tmp;
}

static void l_transform_bytes(uint8_t b[16]) {
    for (int i = 0; i < 16; i++) {
        r_transform_bytes(b);
    }
}

static void init_tables_once(void) {
    if (TABLES_READY) {
        return;
    }
    uint8_t vec[16];
    for (int pos = 0; pos < 16; pos++) {
        for (int val = 0; val < 256; val++) {
            memset(vec, 0, 16);
            vec[pos] = PI[val];
            l_transform_bytes(vec);
            memcpy(&LS_TABLE[pos][val].lo, vec, 8);
            memcpy(&LS_TABLE[pos][val].hi, vec + 8, 8);
        }
    }
    TABLES_READY = 1;
}

static inline void ls_round_u128(u128_t *state, const u128_t *rk) {
    uint8_t b[16];
    uint64_t x0 = state->lo ^ rk->lo;
    uint64_t x1 = state->hi ^ rk->hi;
    memcpy(b, &x0, 8);
    memcpy(b + 8, &x1, 8);

    const u128_t *t0  = &LS_TABLE[0][b[0]];
    const u128_t *t1  = &LS_TABLE[1][b[1]];
    const u128_t *t2  = &LS_TABLE[2][b[2]];
    const u128_t *t3  = &LS_TABLE[3][b[3]];
    const u128_t *t4  = &LS_TABLE[4][b[4]];
    const u128_t *t5  = &LS_TABLE[5][b[5]];
    const u128_t *t6  = &LS_TABLE[6][b[6]];
    const u128_t *t7  = &LS_TABLE[7][b[7]];
    const u128_t *t8  = &LS_TABLE[8][b[8]];
    const u128_t *t9  = &LS_TABLE[9][b[9]];
    const u128_t *t10 = &LS_TABLE[10][b[10]];
    const u128_t *t11 = &LS_TABLE[11][b[11]];
    const u128_t *t12 = &LS_TABLE[12][b[12]];
    const u128_t *t13 = &LS_TABLE[13][b[13]];
    const u128_t *t14 = &LS_TABLE[14][b[14]];
    const u128_t *t15 = &LS_TABLE[15][b[15]];

    state->lo = t0->lo ^ t1->lo ^ t2->lo ^ t3->lo ^
                t4->lo ^ t5->lo ^ t6->lo ^ t7->lo ^
                t8->lo ^ t9->lo ^ t10->lo ^ t11->lo ^
                t12->lo ^ t13->lo ^ t14->lo ^ t15->lo;

    state->hi = t0->hi ^ t1->hi ^ t2->hi ^ t3->hi ^
                t4->hi ^ t5->hi ^ t6->hi ^ t7->hi ^
                t8->hi ^ t9->hi ^ t10->hi ^ t11->hi ^
                t12->hi ^ t13->hi ^ t14->hi ^ t15->hi;
}

static void f_round_bytes(
    const uint8_t k[16],
    const uint8_t a1[16],
    const uint8_t a0[16],
    uint8_t out1[16],
    uint8_t out0[16]
) {
    u128_t st, rk;
    memcpy(&st.lo, a1, 8);
    memcpy(&st.hi, a1 + 8, 8);
    memcpy(&rk.lo, k, 8);
    memcpy(&rk.hi, k + 8, 8);

    ls_round_u128(&st, &rk);

    uint64_t a0_lo, a0_hi;
    memcpy(&a0_lo, a0, 8);
    memcpy(&a0_hi, a0 + 8, 8);
    st.lo ^= a0_lo;
    st.hi ^= a0_hi;

    memcpy(out1, &st.lo, 8);
    memcpy(out1 + 8, &st.hi, 8);
    memcpy(out0, a1, 16);
}

typedef struct {
    u128_t rk[10];
    uint64_t iv_lo;
} kuz_ctx_t;

EXPORT void kuz_init_ctx(kuz_ctx_t *ctx, const uint8_t *key32, const uint8_t *iv8) {
    init_tables_once();

    uint8_t k1[16], k2[16];
    memcpy(k1, key32, 16);
    memcpy(k2, key32 + 16, 16);
    memcpy(&ctx->iv_lo, iv8, 8);

    memcpy(&ctx->rk[0].lo, k1, 8);
    memcpy(&ctx->rk[0].hi, k1 + 8, 8);
    memcpy(&ctx->rk[1].lo, k2, 8);
    memcpy(&ctx->rk[1].hi, k2 + 8, 8);

    uint8_t c[16], n1[16], n2[16];
    for (int i = 0; i < 4; i++) {
        memcpy(n1, k1, 16);
        memcpy(n2, k2, 16);
        for (int j = 1; j <= 8; j++) {
            memset(c, 0, 16);
            c[15] = (uint8_t)(i * 8 + j);
            l_transform_bytes(c);

            uint8_t tmp1[16], tmp0[16];
            f_round_bytes(c, n1, n2, tmp1, tmp0);
            memcpy(n1, tmp1, 16);
            memcpy(n2, tmp0, 16);
        }
        memcpy(&ctx->rk[2 * i + 2].lo, n1, 8);
        memcpy(&ctx->rk[2 * i + 2].hi, n1 + 8, 8);
        memcpy(&ctx->rk[2 * i + 3].lo, n2, 8);
        memcpy(&ctx->rk[2 * i + 3].hi, n2 + 8, 8);
        memcpy(k1, n1, 16);
        memcpy(k2, n2, 16);
    }
}

EXPORT void kuz_encrypt_block(
    const kuz_ctx_t *ctx,
    const uint8_t in16[16],
    uint8_t out16[16]
) {
    u128_t s;
    memcpy(&s.lo, in16, 8);
    memcpy(&s.hi, in16 + 8, 8);

    ls_round_u128(&s, &ctx->rk[0]);
    ls_round_u128(&s, &ctx->rk[1]);
    ls_round_u128(&s, &ctx->rk[2]);
    ls_round_u128(&s, &ctx->rk[3]);
    ls_round_u128(&s, &ctx->rk[4]);
    ls_round_u128(&s, &ctx->rk[5]);
    ls_round_u128(&s, &ctx->rk[6]);
    ls_round_u128(&s, &ctx->rk[7]);
    ls_round_u128(&s, &ctx->rk[8]);

    s.lo ^= ctx->rk[9].lo;
    s.hi ^= ctx->rk[9].hi;

    memcpy(out16, &s.lo, 8);
    memcpy(out16 + 8, &s.hi, 8);
}

static inline uint64_t bswap64_portable(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap64(x);
#else
    return ((x & 0x00000000000000FFULL) << 56) |
           ((x & 0x000000000000FF00ULL) << 40) |
           ((x & 0x0000000000FF0000ULL) << 24) |
           ((x & 0x00000000FF000000ULL) << 8)  |
           ((x & 0x000000FF00000000ULL) >> 8)  |
           ((x & 0x0000FF0000000000ULL) >> 24) |
           ((x & 0x00FF000000000000ULL) >> 40) |
           ((x & 0xFF00000000000000ULL) >> 56);
#endif
}

static inline u128_t kuz_encrypt_ctr_block(const kuz_ctx_t *ctx, uint64_t counter) {
    u128_t s;
    s.lo = ctx->iv_lo;
    s.hi = bswap64_portable(counter);

    ls_round_u128(&s, &ctx->rk[0]);
    ls_round_u128(&s, &ctx->rk[1]);
    ls_round_u128(&s, &ctx->rk[2]);
    ls_round_u128(&s, &ctx->rk[3]);
    ls_round_u128(&s, &ctx->rk[4]);
    ls_round_u128(&s, &ctx->rk[5]);
    ls_round_u128(&s, &ctx->rk[6]);
    ls_round_u128(&s, &ctx->rk[7]);
    ls_round_u128(&s, &ctx->rk[8]);

    s.lo ^= ctx->rk[9].lo;
    s.hi ^= ctx->rk[9].hi;
    return s;
}

EXPORT void kuz_ctr_transform(
    const kuz_ctx_t *ctx,
    const uint8_t *src,
    uint8_t *dst,
    size_t len
) {
    uint64_t block_idx = 0;
    size_t offset = 0;

    while (offset + 16 <= len) {
        u128_t gamma = kuz_encrypt_ctr_block(ctx, block_idx++);
        uint64_t s0, s1;
        memcpy(&s0, src + offset, 8);
        memcpy(&s1, src + offset + 8, 8);
        s0 ^= gamma.lo;
        s1 ^= gamma.hi;
        memcpy(dst + offset, &s0, 8);
        memcpy(dst + offset + 8, &s1, 8);
        offset += 16;
    }

    if (offset < len) {
        u128_t gamma = kuz_encrypt_ctr_block(ctx, block_idx);
        uint8_t tail_gamma[16];
        memcpy(tail_gamma, &gamma.lo, 8);
        memcpy(tail_gamma + 8, &gamma.hi, 8);
        size_t rem = len - offset;
        for (size_t i = 0; i < rem; i++) {
            dst[offset + i] = src[offset + i] ^ tail_gamma[i];
        }
    }
}

EXPORT void kuz_ctr_transform_batch(
    const kuz_ctx_t *ctx,
    const uint8_t *flat_src,
    uint8_t *flat_dst,
    const size_t *offsets,
    const size_t *lengths,
    size_t count
) {
    for (size_t i = 0; i < count; i++) {
        size_t len = lengths[i];
        if (len > 0) {
            size_t off = offsets[i];
            kuz_ctr_transform(ctx, flat_src + off, flat_dst + off, len);
        }
    }
}