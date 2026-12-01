/* ES10a/ES10b/ES10c queries against a fake eUICC: every APDU response is fuzz data.
 * byte0 selects the public libeuicc call; the rest is the card's response stream. */
#include "fuzz_common.h"

#include <euicc/es10a.h>
#include <euicc/es10b.h>
#include <euicc/es10c.h>
#include <euicc/es10c_ex.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct fz f = {data, size};
    uint8_t sel;
    if (fz_u8(&f, &sel) < 0)
        return -1;

    struct euicc_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.apdu.interface = &fz_apdu_if;
    ctx.userdata = &f;
    if (euicc_init(&ctx) < 0)
        return 0;

    switch (sel % 15) {
    case 0: {
        struct es10c_profile_info_list *l = NULL;
        if (es10c_get_profiles_info(&ctx, &l) == 0)
            es10c_profile_info_list_free_all(l);
        break;
    }
    case 1: {
        struct es10c_ex_euiccinfo2 info;
        memset(&info, 0, sizeof(info));
        if (es10c_ex_get_euiccinfo2(&ctx, &info) == 0)
            es10c_ex_euiccinfo2_free(&info);
        break;
    }
    case 2: {
        struct es10b_notification_metadata_list *l = NULL;
        if (es10b_list_notification(&ctx, &l) == 0)
            es10b_notification_metadata_list_free_all(l);
        break;
    }
    case 3: {
        struct es10b_pending_notification pn;
        memset(&pn, 0, sizeof(pn));
        if (es10b_retrieve_notifications_list(&ctx, &pn, 1) == 0)
            es10b_pending_notification_free(&pn);
        break;
    }
    case 4: {
        struct es10a_euicc_configured_addresses a;
        memset(&a, 0, sizeof(a));
        if (es10a_get_euicc_configured_addresses(&ctx, &a) == 0)
            es10a_euicc_configured_addresses_free(&a);
        break;
    }
    case 5: {
        char *eid = NULL;
        if (es10c_get_eid(&ctx, &eid) == 0)
            free(eid);
        break;
    }
    case 6: {
        struct es10b_rat *l = NULL;
        if (es10b_get_rat(&ctx, &l) == 0)
            es10b_rat_list_free_all(l);
        break;
    }
    case 7:
        es10c_enable_profile(&ctx, "8949012345678901415", 1);
        break;
    case 8:
        es10c_disable_profile(&ctx, "A0000005591010FFFFFFFF8900001100", 0);
        break;
    case 9:
        es10c_delete_profile(&ctx, "894901234567890141");
        break;
    case 10:
        es10c_set_nickname(&ctx, "8949012345678901415", "nick");
        break;
    case 11:
        es10b_remove_notification_from_list(&ctx, 7);
        break;
    case 12: {
        char *c = NULL, *i = NULL;
        if (es10b_get_euicc_challenge_r(&ctx, &c) == 0)
            free(c);
        if (es10b_get_euicc_info_r(&ctx, &i) == 0)
            free(i);
        break;
    }
    case 13:
        es10c_euicc_memory_reset(&ctx);
        break;
    case 14:
        es10a_set_default_dp_address(&ctx, "smdp.example.com");
        break;
    }

    euicc_fini(&ctx);
    return 0;
}
