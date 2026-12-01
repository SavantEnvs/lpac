/* es8p_metadata_parse: the base64 StoreMetadataRequest an SM-DP+ returns as profileMetadata.
 * byte0 bit0 clear: the rest is the base64 text itself (exercises the decoder);
 * set: the rest is raw DER, base64-encoded first so the DER parser sees it directly. */
#include <euicc/base64.h>
#include <euicc/es8p.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;
    const uint8_t mode = data[0];
    data++;
    size--;

    char *s;
    if (mode & 1) {
        s = malloc((size_t)euicc_base64_encode_len((int)size) + 1);
        if (!s)
            return 0;
        euicc_base64_encode(s, data, (int)size);
    } else {
        s = malloc(size + 1);
        if (!s)
            return 0;
        memcpy(s, data, size);
        s[size] = '\0';
    }

    struct es8p_metadata *m = NULL;
    if (es8p_metadata_parse(&m, s) == 0)
        es8p_metadata_free(&m);
    free(s);
    return 0;
}
