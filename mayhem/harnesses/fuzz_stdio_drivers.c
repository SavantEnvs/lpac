/* lpac's stdio APDU and HTTP drivers (driver/apdu/stdio.c, driver/http/stdio.c): the backends
 * `LPAC_APDU=stdio LPAC_HTTP=stdio lpac ...` loads, which read one JSON line per response from
 * stdin ({"type":"apdu","payload":{"ecode":0,"data":"<hex>"}} / {"type":"http","payload":
 * {"rcode":200,"rx":"<hex>"}}). The fuzz input (after the selector byte) is that stdin stream.
 * The drivers are linked in-process (build.sh renames each one's exported `driver_if`) and
 * initialised through driver_if.init exactly as euicc-driver-loader does; byte0 picks the
 * libeuicc operation the lpac applets would run on top of them. stdin is a per-input fmemopen
 * stream; stdout (the drivers' JSON requests) goes to /dev/null, opened once. */
#include <driver.h>
#include <euicc/es10b.h>
#include <euicc/es10c.h>
#include <euicc/es10c_ex.h>
#include <euicc/es9p.h>
#include <euicc/euicc.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const struct euicc_driver driver_if_apdu_stdio;
extern const struct euicc_driver driver_if_http_stdio;

static FILE *devnull;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    devnull = fopen("/dev/null", "w");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return -1;
    const uint8_t sel = data[0];
    char *buf = malloc(size - 1);
    if (!buf)
        return 0;
    memcpy(buf, data + 1, size - 1);
    FILE *in = fmemopen(buf, size - 1, "r");
    if (!in) {
        free(buf);
        return 0;
    }
    FILE *saved_in = stdin, *saved_out = stdout;
    stdin = in;
    if (devnull)
        stdout = devnull;

    struct euicc_apdu_interface apdu_if;
    struct euicc_http_interface http_if;
    memset(&apdu_if, 0, sizeof(apdu_if));
    memset(&http_if, 0, sizeof(http_if));
    driver_if_apdu_stdio.init(&apdu_if);
    driver_if_http_stdio.init(&http_if);

    struct euicc_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.apdu.interface = &apdu_if;
    ctx.http.interface = &http_if;
    ctx.http.server_address = "smdp.example.com";

    if (euicc_init(&ctx) == 0) {
        switch (sel % 5) {
        case 0: { /* lpac profile list */
            struct es10c_profile_info_list *l = NULL;
            if (es10c_get_profiles_info(&ctx, &l) == 0)
                es10c_profile_info_list_free_all(l);
            break;
        }
        case 1: { /* lpac chip info */
            char *eid = NULL;
            struct es10c_ex_euiccinfo2 info;
            memset(&info, 0, sizeof(info));
            if (es10c_get_eid(&ctx, &eid) == 0)
                free(eid);
            if (es10c_ex_get_euiccinfo2(&ctx, &info) == 0)
                es10c_ex_euiccinfo2_free(&info);
            break;
        }
        case 2: { /* lpac notification process */
            struct es10b_pending_notification pn;
            memset(&pn, 0, sizeof(pn));
            if (es10b_retrieve_notifications_list(&ctx, &pn, 1) == 0) {
                if (pn.b64_PendingNotification)
                    es9p_handle_notification(&ctx, pn.b64_PendingNotification);
                es10b_pending_notification_free(&pn);
            }
            break;
        }
        case 3: { /* lpac profile download */
            struct es10b_load_bound_profile_package_result r;
            memset(&r, 0, sizeof(r));
            if (es10b_get_euicc_challenge_and_info(&ctx) == 0 && es9p_initiate_authentication(&ctx) == 0
                && es10b_authenticate_server(&ctx, NULL, NULL) == 0 && es9p_authenticate_client(&ctx) == 0
                && es10b_prepare_download(&ctx, NULL) == 0 && es9p_get_bound_profile_package(&ctx) == 0) {
                es10b_load_bound_profile_package(&ctx, &r);
                free(r.iccid);
            } else {
                es10b_cancel_session(&ctx, ES10B_CANCEL_SESSION_REASON_ENDUSERREJECTION);
                es9p_cancel_session(&ctx);
            }
            euicc_http_cleanup(&ctx);
            break;
        }
        case 4: { /* lpac profile discovery */
            char **list = NULL;
            if (es10b_get_euicc_challenge_and_info(&ctx) == 0 && es9p_initiate_authentication(&ctx) == 0
                && es10b_authenticate_server(&ctx, NULL, NULL) == 0 && es11_authenticate_client(&ctx, &list) == 0)
                es11_smdp_list_free_all(list);
            euicc_http_cleanup(&ctx);
            break;
        }
        }
        euicc_fini(&ctx);
    }

    stdin = saved_in;
    stdout = saved_out;
    fclose(in);
    free(buf);
    return 0;
}
