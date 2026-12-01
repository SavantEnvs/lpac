/* The full profile download flow, as src/applet/profile/download.c drives it, against a
 * fake eUICC and a fake SM-DP+ on one ctx. Card and server responses are interleaved in
 * the order the library asks for them (fuzz_common.h); byte0 picks the stopping point and
 * whether the confirmation-code / IMEI options are set. */
#include "fuzz_common.h"

#include <euicc/es10b.h>
#include <euicc/es9p.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct fz f = {data, size};
    uint8_t sel;
    if (fz_u8(&f, &sel) < 0)
        return -1;

    struct euicc_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.apdu.interface = &fz_apdu_if;
    ctx.http.interface = &fz_http_if;
    ctx.http.server_address = "smdp.example.com";
    ctx.userdata = &f;
    if (euicc_init(&ctx) < 0)
        return 0;

    const char *matching_id = (sel & 1) ? "MATCHINGID-1234" : NULL;
    const char *imei = (sel & 2) ? "354901234567895" : NULL;
    const char *cc = (sel & 4) ? "1234" : NULL;
    struct es10b_load_bound_profile_package_result result;
    memset(&result, 0, sizeof(result));

    if (es10b_get_euicc_challenge_and_info(&ctx))
        goto cancel;
    if (es9p_initiate_authentication(&ctx))
        goto cancel;
    if (es10b_authenticate_server(&ctx, matching_id, imei))
        goto cancel;
    if (sel & 8) {
        char **list = NULL;
        if (es11_authenticate_client(&ctx, &list) == 0)
            es11_smdp_list_free_all(list);
        goto cancel;
    }
    if (es9p_authenticate_client(&ctx))
        goto cancel;
    if (es10b_prepare_download(&ctx, cc))
        goto cancel;
    if (es9p_get_bound_profile_package(&ctx))
        goto cancel;
    es10b_load_bound_profile_package(&ctx, &result);
    free(result.iccid);
    goto out;

cancel:
    es10b_cancel_session(&ctx, ES10B_CANCEL_SESSION_REASON_ENDUSERREJECTION);
    es9p_cancel_session(&ctx);
out:
    (void)fz_touch_status(&ctx);
    euicc_http_cleanup(&ctx);
    euicc_fini(&ctx);
    return 0;
}
