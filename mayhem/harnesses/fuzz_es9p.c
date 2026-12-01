/* ES9+/ES11 client calls against a fake SM-DP+/SM-DS: every HTTP response is fuzz data.
 * byte0 selects the call; the rest is the server's response stream (fuzz_common.h). */
#include "fuzz_common.h"

#include <euicc/base64.h>
#include <euicc/es10b.h>
#include <euicc/es9p.h>

static const char *SMDP = "smdp.example.com";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct fz f = {data, size};
    uint8_t sel;
    if (fz_u8(&f, &sel) < 0)
        return -1;

    struct euicc_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.http.interface = &fz_http_if;
    ctx.http.server_address = SMDP;
    ctx.userdata = &f;

    switch (sel % 6) {
    case 0: {
        char *tid = NULL;
        struct es10b_authenticate_server_param p;
        memset(&p, 0, sizeof(p));
        if (es9p_initiate_authentication_r(&ctx, &tid, &p, SMDP, "AAAAAAAAAAAAAAAAAAAAAA==", "vyCB") == 0) {
            free(tid);
            es10b_authenticate_server_param_free(&p);
        }
        break;
    }
    case 1: {
        struct es10b_prepare_download_param p;
        memset(&p, 0, sizeof(p));
        if (es9p_authenticate_client_r(&ctx, &p, SMDP, "0123456789ABCDEF", "vziB") == 0)
            es10b_prepare_download_param_free(&p);
        break;
    }
    case 2: {
        char *bpp = NULL;
        if (es9p_get_bound_profile_package_r(&ctx, &bpp, SMDP, "0123456789ABCDEF", "vyGB") == 0)
            free(bpp);
        break;
    }
    case 3:
        es9p_cancel_session_r(&ctx, SMDP, "0123456789ABCDEF", "vyGB");
        break;
    case 4: {
        char **list = NULL;
        if (es11_authenticate_client_r(&ctx, &list, SMDP, "0123456789ABCDEF", "vziB") == 0)
            es11_smdp_list_free_all(list);
        break;
    }
    case 5: {
        /* The pending notification (from the card) names the server to notify: its DER is the
         * next chunk, base64-encoded as libeuicc's own callers pass it. */
        const uint8_t *d;
        size_t l;
        if (fz_chunk(&f, &d, &l) < 0)
            break;
        char *b64 = malloc((size_t)euicc_base64_encode_len((int)l) + 1);
        if (!b64)
            break;
        euicc_base64_encode(b64, d, (int)l);
        es9p_handle_notification(&ctx, b64);
        free(b64);
        break;
    }
    }

    (void)fz_touch_status(&ctx);
    euicc_http_cleanup(&ctx);
    return 0;
}
