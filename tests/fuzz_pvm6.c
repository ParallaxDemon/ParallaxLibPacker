/* Fuzz target for the freestanding PVM6 block verifier. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../upx-devel/src/parallax_pvm6.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t work[8192];
    uint32_t prog, unc, cpr;
    uint8_t method, tag, ftid, cto;
    size_t len;

    if (size < 16 || size > sizeof(work))
        return 0;
    memcpy(work, data, size);
    prog = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    unc = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
          ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    cpr = (uint32_t)(size - 12);
    method = data[8];
    tag = data[9];
    ftid = data[10];
    cto = data[11];
    len = size - 12;
    (void)parallax_pvm6_open(work + 12, len, prog, unc, cpr,
                             method, tag, ftid, cto);
    return 0;
}
