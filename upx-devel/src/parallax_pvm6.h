#pragma once

/*
 * Parallax PVM6 - keyed transport layer above PVM4.
 *
 * Freestanding C: compiled into the packer and into the ARM64 ELF-SO runtime
 * stub. PVM6 adds three things that PVM4 alone does not provide:
 *
 *   1. a per-build key (parallax_pvm6_key.h) compiled into both sides;
 *   2. a ChaCha-shaped keystream so on-disk block bytes are key-dependent;
 *   3. a 16-bit keyed SipHash-style integrity tag carried in the otherwise
 *      unused b_ftid/b_cto8 bytes of each b_info header.
 *
 * The tag is an anti-patch check, not a cryptographic authentication of the
 * whole library. A confirmed mismatch terminates the process before the block
 * reaches the decompressor. Decompression validity is a second independent
 * check. The build key still exists in the executable, so a full memory dump
 * on a rooted device remains outside this layer's guarantee.
 */

/* No system includes: the UPX stub builds with -nostdinc. size_t and the
   fixed-width integer types come from stub/include/linux.h; the packer side
   already has them through conf.h. */

#include "parallax_vm4.h"
#include "parallax_pvm6_key.h"

#define PARALLAX_PVM6_MARKER      0xC0u
#define PARALLAX_PVM6_MARKER_MASK 0xF0u
#define PARALLAX_PVM6_LANE_MASK   0x03u

static inline uint32_t parallax_pvm6_rotl32(uint32_t x, unsigned n) {
    n &= 31u;
    return n ? ((x << n) | (x >> (32u - n))) : x;
}

static inline uint32_t parallax_pvm6_load32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void parallax_pvm6_store32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static inline uint64_t parallax_pvm6_rotl64(uint64_t x, unsigned n) {
    n &= 63u;
    return n ? ((x << n) | (x >> (64u - n))) : x;
}

/* ---------------- ChaCha-shaped keystream ---------------- */

static inline void parallax_pvm6_qr(uint32_t *a, uint32_t *b,
                                    uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = parallax_pvm6_rotl32(*d, 16);
    *c += *d; *b ^= *c; *b = parallax_pvm6_rotl32(*b, 12);
    *a += *b; *d ^= *a; *d = parallax_pvm6_rotl32(*d,  8);
    *c += *d; *b ^= *c; *b = parallax_pvm6_rotl32(*b,  7);
}

static inline void parallax_pvm6_nonce(uint32_t program_id, uint32_t unc_len,
                                       uint32_t cpr_len, unsigned char method,
                                       unsigned char tag,
                                       uint32_t *n0, uint32_t *n1) {
    *n0 = program_id ^ (unc_len * 0x9e3779b9u)
          ^ ((uint32_t)method << 24) ^ ((uint32_t)(tag & 0x03u) << 16);
    *n1 = cpr_len ^ (program_id >> 7) ^ 0x6a09e667u;
}

static inline void parallax_pvm6_stream_block(unsigned char out[64],
                                              uint32_t counter,
                                              uint32_t program_id,
                                              uint32_t unc_len,
                                              uint32_t cpr_len,
                                              unsigned char method,
                                              unsigned char tag) {
    static const uint32_t sigma[4] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u
    };
    uint32_t x[16];
    uint32_t initial[16];
    uint32_t n0, n1;
    unsigned round;
    unsigned i;

    parallax_pvm6_nonce(program_id, unc_len, cpr_len, method, tag, &n0, &n1);
    x[0] = sigma[0]; x[1] = sigma[1]; x[2] = sigma[2]; x[3] = sigma[3];
    x[4] = PARALLAX_PVM6_K0; x[5] = PARALLAX_PVM6_K1;
    x[6] = PARALLAX_PVM6_K2; x[7] = PARALLAX_PVM6_K3;
    x[8] = PARALLAX_PVM6_K4; x[9] = PARALLAX_PVM6_K5;
    x[10] = PARALLAX_PVM6_K6; x[11] = PARALLAX_PVM6_K7;
    x[12] = counter; x[13] = n0; x[14] = n1; x[15] = 0x504d5636u;
    for (i = 0; i < 16u; ++i)
        initial[i] = x[i];

    for (round = 0; round < 10u; ++round) {
        parallax_pvm6_qr(&x[0], &x[4], &x[8],  &x[12]);
        parallax_pvm6_qr(&x[1], &x[5], &x[9],  &x[13]);
        parallax_pvm6_qr(&x[2], &x[6], &x[10], &x[14]);
        parallax_pvm6_qr(&x[3], &x[7], &x[11], &x[15]);
        parallax_pvm6_qr(&x[0], &x[5], &x[10], &x[15]);
        parallax_pvm6_qr(&x[1], &x[6], &x[11], &x[12]);
        parallax_pvm6_qr(&x[2], &x[7], &x[8],  &x[13]);
        parallax_pvm6_qr(&x[3], &x[4], &x[9],  &x[14]);
    }
    for (i = 0; i < 16u; ++i)
        parallax_pvm6_store32(out + (i * 4u), x[i] + initial[i]);
}

static inline void parallax_pvm6_xor(unsigned char *data, size_t len,
                                     uint32_t program_id, uint32_t unc_len,
                                     uint32_t cpr_len, unsigned char method,
                                     unsigned char tag) {
    unsigned char stream[64];
    size_t done = 0;
    while (done < len) {
        size_t take = len - done;
        size_t i;
        if (take > sizeof(stream))
            take = sizeof(stream);
        parallax_pvm6_stream_block(stream, (uint32_t)(done / sizeof(stream)),
                                   program_id, unc_len, cpr_len, method, tag);
        for (i = 0; i < take; ++i)
            data[done + i] ^= stream[i];
        done += take;
    }
}

/* ---------------- keyed 64-bit integrity digest ---------------- */

typedef struct {
    uint64_t v0, v1, v2, v3;
    unsigned char tail[8];
    unsigned tail_len;
} parallax_pvm6_sip;

#define PARALLAX_PVM6_SIPROUND(s) do {                                       \
    (s)->v0 += (s)->v1; (s)->v1 = parallax_pvm6_rotl64((s)->v1, 13);          \
    (s)->v1 ^= (s)->v0; (s)->v0 = parallax_pvm6_rotl64((s)->v0, 32);          \
    (s)->v2 += (s)->v3; (s)->v3 = parallax_pvm6_rotl64((s)->v3, 16);          \
    (s)->v3 ^= (s)->v2;                                                       \
    (s)->v0 += (s)->v3; (s)->v3 = parallax_pvm6_rotl64((s)->v3, 21);          \
    (s)->v3 ^= (s)->v0;                                                       \
    (s)->v2 += (s)->v1; (s)->v1 = parallax_pvm6_rotl64((s)->v1, 17);          \
    (s)->v1 ^= (s)->v2; (s)->v2 = parallax_pvm6_rotl64((s)->v2, 32);          \
} while (0)

static inline uint64_t parallax_pvm6_sip_load64(const unsigned char *p) {
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < 8u; ++i)
        v |= ((uint64_t)p[i]) << (i * 8u);
    return v;
}

static inline void parallax_pvm6_sip_init(parallax_pvm6_sip *s) {
    uint64_t k0 = ((uint64_t)PARALLAX_PVM6_K0 << 32) | PARALLAX_PVM6_K1;
    uint64_t k1 = ((uint64_t)PARALLAX_PVM6_K2 << 32) | PARALLAX_PVM6_K3;
    s->v0 = 0x736f6d6570736575ULL ^ k0;
    s->v1 = 0x646f72616e646f6dULL ^ k1;
    s->v2 = 0x6c7967656e657261ULL ^ k0;
    s->v3 = 0x7465646279746573ULL ^ k1;
    s->tail_len = 0;
}

static inline void parallax_pvm6_sip_block(parallax_pvm6_sip *s,
                                           const unsigned char *p) {
    uint64_t m = parallax_pvm6_sip_load64(p);
    s->v3 ^= m;
    PARALLAX_PVM6_SIPROUND(s);
    PARALLAX_PVM6_SIPROUND(s);
    s->v0 ^= m;
}

static inline void parallax_pvm6_sip_update(parallax_pvm6_sip *s,
                                            const unsigned char *p,
                                            size_t n) {
    size_t i = 0;
    if (s->tail_len != 0) {
        while (s->tail_len < 8u && i < n)
            s->tail[s->tail_len++] = p[i++];
        if (s->tail_len == 8u) {
            parallax_pvm6_sip_block(s, s->tail);
            s->tail_len = 0;
        }
    }
    while (i + 8u <= n) {
        parallax_pvm6_sip_block(s, p + i);
        i += 8u;
    }
    {
        size_t const rem = n - i;  /* always < 8 after the loop above */
        size_t j;
        for (j = 0; j < rem; ++j)
            s->tail[s->tail_len++] = p[i + j];
    }
}

static inline uint64_t parallax_pvm6_sip_final(parallax_pvm6_sip *s,
                                               uint64_t total_len) {
    uint64_t m = ((uint64_t)total_len) << 56;
    unsigned i;
    for (i = 0; i < s->tail_len; ++i)
        m |= ((uint64_t)s->tail[i]) << (i * 8u);
    s->v3 ^= m;
    PARALLAX_PVM6_SIPROUND(s);
    PARALLAX_PVM6_SIPROUND(s);
    s->v0 ^= m;
    s->v2 ^= 0xffULL;
    for (i = 0; i < 4u; ++i)
        PARALLAX_PVM6_SIPROUND(s);
    return s->v0 ^ s->v1 ^ s->v2 ^ s->v3;
}

static inline uint16_t parallax_pvm6_mac(const unsigned char *data, size_t len,
                                         uint32_t program_id, uint32_t unc_len,
                                         uint32_t cpr_len, unsigned char method,
                                         unsigned char tag) {
    unsigned char meta[16];
    parallax_pvm6_sip s;
    parallax_pvm6_store32(meta, program_id);
    parallax_pvm6_store32(meta + 4u, unc_len);
    parallax_pvm6_store32(meta + 8u, cpr_len);
    meta[12] = method;
    meta[13] = (unsigned char)(tag & 0x03u);
    meta[14] = 0x50u;
    meta[15] = 0x36u;
    parallax_pvm6_sip_init(&s);
    parallax_pvm6_sip_update(&s, meta, sizeof(meta));
    parallax_pvm6_sip_update(&s, data, len);
    return (uint16_t)parallax_pvm6_sip_final(&s, (uint64_t)sizeof(meta) + len);
}

static inline int parallax_pvm6_is_tag(unsigned tag) {
    return (tag & PARALLAX_PVM6_MARKER_MASK) == PARALLAX_PVM6_MARKER;
}

static inline unsigned char parallax_pvm6_tag(uint32_t program_id,
                                              unsigned lane) {
    /* Bits 4-7 are the marker and bits 0-1 the lane. Do not use bits 2-3 for
       extra diversification: they overlap PARALLAX_PVM6_MARKER_MASK. */
    (void)program_id;
    return (unsigned char)(PARALLAX_PVM6_MARKER |
                           (lane & PARALLAX_PVM6_LANE_MASK));
}

/* Pack-side helper: PVM4 encode, then keyed stream, then 16-bit tag. */
static inline void parallax_pvm6_seal(
        unsigned char *data, size_t len,
        uint32_t program_id, uint32_t unc_len, uint32_t cpr_len,
        unsigned char method, unsigned char tag,
        unsigned char *ftid_out, unsigned char *cto_out) {
    uint16_t mac;
    parallax_pvm6_xor(data, len, program_id, unc_len, cpr_len, method, tag);
    mac = parallax_pvm6_mac(data, len, program_id, unc_len, cpr_len, method, tag);
    *ftid_out = (unsigned char)((mac >> 8) & 0xffu);
    *cto_out = (unsigned char)(mac & 0xffu);
}

/* Runtime helper: verify tag, undo stream, undo PVM4. 0 = success. */
static inline int parallax_pvm6_open(
        unsigned char *data, size_t len,
        uint32_t program_id, uint32_t unc_len, uint32_t cpr_len,
        unsigned char method, unsigned char tag,
        unsigned char ftid, unsigned char cto) {
    uint16_t expected = (uint16_t)(((uint16_t)ftid << 8) | cto);
    if (expected != parallax_pvm6_mac(data, len, program_id, unc_len,
                                      cpr_len, method, tag))
        return -1;
    parallax_pvm6_xor(data, len, program_id, unc_len, cpr_len, method, tag);
    parallax_vm4_decode(data, len, program_id, unc_len, cpr_len, method, tag);
    return 0;
}
