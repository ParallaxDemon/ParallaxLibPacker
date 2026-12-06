#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../upx-devel/src/parallax_pvm6.h"

static void fill(unsigned char *p, size_t n, unsigned seed) {
    size_t i;
    for (i = 0; i < n; ++i)
        p[i] = (unsigned char)((i * 37u + (i >> 3) * 11u + seed) & 0xffu);
}

int main(void) {
    static const size_t lengths[] = {1u, 7u, 8u, 63u, 64u, 65u, 1024u, 4097u};
    unsigned char original[4097];
    unsigned char work[4097];
    size_t li;
    unsigned lane;
    const uint32_t prog = 0x7b21c04du;

    for (li = 0; li < sizeof(lengths) / sizeof(lengths[0]); ++li) {
        size_t const len = lengths[li];
        for (lane = 0; lane < 4u; ++lane) {
            unsigned char tag = parallax_pvm6_tag(prog, lane);
            unsigned char ftid = 0;
            unsigned char cto = 0;
            fill(original, len, (unsigned)len + lane);
            memcpy(work, original, len);

            if (!parallax_pvm6_is_tag(tag)) {
                fprintf(stderr, "PVM6 marker missing for lane %u\n", lane);
                return 1;
            }
            parallax_vm4_encode(work, len, prog, (uint32_t)len,
                                (uint32_t)len, 14u, tag);
            parallax_pvm6_seal(work, len, prog, (uint32_t)len,
                               (uint32_t)len, 14u, tag, &ftid, &cto);
            if ((ftid == 0u && cto == 0u) ||
                memcmp(work, original, len) == 0) {
                fprintf(stderr, "PVM6 lane %u len %zu produced identity\n",
                        lane, len);
                return 2;
            }
            if (parallax_pvm6_open(work, len, prog, (uint32_t)len,
                                   (uint32_t)len, 14u, tag, ftid, cto) != 0) {
                fprintf(stderr, "PVM6 open failed lane %u len %zu\n", lane, len);
                return 3;
            }
            if (memcmp(work, original, len) != 0) {
                fprintf(stderr, "PVM6 round trip failed lane %u len %zu\n",
                        lane, len);
                return 4;
            }

            /* A flipped transport byte must be rejected before decompression. */
            memcpy(work, original, len);
            parallax_vm4_encode(work, len, prog, (uint32_t)len,
                                (uint32_t)len, 14u, tag);
            parallax_pvm6_seal(work, len, prog, (uint32_t)len,
                               (uint32_t)len, 14u, tag, &ftid, &cto);
            work[len / 2u] ^= 0x80u;
            if (parallax_pvm6_open(work, len, prog, (uint32_t)len,
                                   (uint32_t)len, 14u, tag, ftid, cto) == 0) {
                fprintf(stderr, "PVM6 accepted tampered block lane %u len %zu\n",
                        lane, len);
                return 5;
            }

            /* A different program id must not open the same block. */
            work[len / 2u] ^= 0x80u;
            if (parallax_pvm6_open(work, len, prog + 1u, (uint32_t)len,
                                   (uint32_t)len, 14u, tag, ftid, cto) == 0) {
                fprintf(stderr, "PVM6 accepted wrong program id\n");
                return 6;
            }
        }
    }

    puts("PVM6 keyed transport + integrity vectors: PASS");
    return 0;
}
