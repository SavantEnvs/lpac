/* libeuicc's public BER-TLV API (euicc/derutil.h): walk the tree, look tags up, convert
 * values, and re-pack what was parsed. */
#include <euicc/derutil.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char *bit_desc[] = {"b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", NULL};

static void walk(const uint8_t *buf, uint32_t len, int depth) {
    struct euicc_derutil_node n, prev;
    if (depth > 16)
        return;
    if (euicc_derutil_unpack_first(&n, buf, len) < 0)
        return;
    for (;;) {
        /* The converters are applied the way libeuicc applies them: bin2long to short INTEGER-like
         * values (the library reads seqNumber/enums of at most a few octets), bin2bits_str to a
         * BIT STRING whose initial octet is the unused-bit count, 0..7 by X.690 8.6.2.2. The
         * converters on arbitrary content are still reached through fuzz_es10 / fuzz_download. */
        if (n.length >= 1 && n.length <= 4)
            (void)euicc_derutil_convert_bin2long(n.value, n.length);
        if (n.length >= 1 && n.value[0] <= 7) {
            const char **bits = NULL;
            if (euicc_derutil_convert_bin2bits_str(&bits, n.value, (int)n.length, bit_desc) == 0)
                free(bits);
        }
        if (n.tag & 0x20) /* constructed: descend */
            walk(n.value, n.length, depth + 1);
        prev = n;
        if (euicc_derutil_unpack_next(&n, &prev, buf, len) < 0)
            break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return -1;
    const uint16_t tag = (uint16_t)((data[0] << 8) | data[1]);
    const uint8_t *buf = data + 2;
    const uint32_t len = (uint32_t)(size - 2);

    walk(buf, len, 0);

    struct euicc_derutil_node n;
    if (euicc_derutil_unpack_find_tag(&n, tag, buf, len) == 0) {
        /* Re-pack the found node as a primitive with its parsed value. */
        struct euicc_derutil_node out;
        memset(&out, 0, sizeof(out));
        out.tag = n.tag;
        out.length = n.length;
        out.value = n.value;
        uint8_t *packed = NULL;
        uint32_t packed_len = 0;
        if (euicc_derutil_pack_alloc(&packed, &packed_len, &out) == 0)
            free(packed);
    }
    const uint16_t alias[] = {tag, 0xBF2D, 0x5A};
    (void)euicc_derutil_unpack_find_alias_tags(&n, alias, 3, buf, len);
    return 0;
}
