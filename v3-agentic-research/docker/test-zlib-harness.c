#include <stdint.h>
#include <stdlib.h>
#include "zlib.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 1024 * 1024) return 0;
    uLongf capacity = compressBound((uLong)size);
    Bytef *output = (Bytef *)malloc(capacity);
    if (output != NULL) {
        compress2(output, &capacity, data, (uLong)size, Z_DEFAULT_COMPRESSION);
        free(output);
    }
    return 0;
}
