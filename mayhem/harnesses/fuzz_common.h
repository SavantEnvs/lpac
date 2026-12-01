/* Shared fake transports for the lpac libeuicc fuzz harnesses.
 *
 * libeuicc reads untrusted bytes from two places only: APDU responses from the eUICC
 * (struct euicc_apdu_interface.transmit) and HTTP response bodies from the SM-DP+/SM-DS
 * server (struct euicc_http_interface.transmit). Both are callback structs on euicc_ctx,
 * so the harnesses plug in transports that replay records taken from the fuzz input.
 *
 * Input stream: records consumed in order.
 *   APDU response:  u16be length + bytes (last two bytes are SW1 SW2, as from a card)
 *   HTTP response:  u8 status selector (bit7 set -> HTTP 500, else 200) + u16be length + body
 * When the input is exhausted the transport reports a transport error (-1), which the
 * library handles as a failed exchange (this also ends the SW1=0x61 GET RESPONSE loop).
 * No state survives an input: everything hangs off a stack euicc_ctx. */
#pragma once

#include <euicc/euicc.h>
#include <euicc/interface.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct fz {
    const uint8_t *p;
    size_t n;
};

static inline int fz_u8(struct fz *f, uint8_t *out) {
    if (f->n < 1)
        return -1;
    *out = f->p[0];
    f->p++;
    f->n--;
    return 0;
}

static inline int fz_chunk(struct fz *f, const uint8_t **out, size_t *len) {
    if (f->n < 2)
        return -1;
    size_t l = ((size_t)f->p[0] << 8) | f->p[1];
    f->p += 2;
    f->n -= 2;
    if (l > f->n)
        l = f->n;
    *out = f->p;
    *len = l;
    f->p += l;
    f->n -= l;
    return 0;
}

/* NUL-terminated heap copy of the next chunk (NULL when exhausted). */
static inline char *fz_cstr(struct fz *f) {
    const uint8_t *d;
    size_t l;
    if (fz_chunk(f, &d, &l) < 0)
        return NULL;
    char *s = malloc(l + 1);
    if (!s)
        return NULL;
    memcpy(s, d, l);
    s[l] = '\0';
    return s;
}

static int fz_apdu_connect(struct euicc_ctx *ctx) {
    (void)ctx;
    return 0;
}
static void fz_apdu_disconnect(struct euicc_ctx *ctx) { (void)ctx; }
static int fz_apdu_open(struct euicc_ctx *ctx, const uint8_t *aid, uint8_t aid_len) {
    (void)ctx;
    (void)aid;
    (void)aid_len;
    return 1;
}
static void fz_apdu_close(struct euicc_ctx *ctx, uint8_t channel) {
    (void)ctx;
    (void)channel;
}
static int fz_apdu_transmit(struct euicc_ctx *ctx, uint8_t **rx, uint32_t *rx_len, const uint8_t *tx,
                            uint32_t tx_len) {
    (void)tx;
    (void)tx_len;
    struct fz *f = ctx->userdata;
    const uint8_t *d;
    size_t l;
    if (fz_chunk(f, &d, &l) < 0)
        return -1;
    *rx = malloc(l ? l : 1);
    if (!*rx)
        return -1;
    memcpy(*rx, d, l);
    *rx_len = (uint32_t)l;
    return 0;
}

static int fz_http_transmit(struct euicc_ctx *ctx, const char *url, uint32_t *rcode, uint8_t **rx,
                            uint32_t *rx_len, const uint8_t *tx, uint32_t tx_len, const char **headers) {
    (void)url;
    (void)tx;
    (void)tx_len;
    (void)headers;
    struct fz *f = ctx->userdata;
    uint8_t sel;
    const uint8_t *d;
    size_t l;
    if (fz_u8(f, &sel) < 0 || fz_chunk(f, &d, &l) < 0)
        return -1;
    *rcode = (sel & 0x80) ? 500 : 200;
    *rx = malloc(l ? l : 1);
    if (!*rx)
        return -1;
    memcpy(*rx, d, l);
    *rx_len = (uint32_t)l;
    return 0;
}

static const struct euicc_apdu_interface fz_apdu_if = {
    .connect = fz_apdu_connect,
    .disconnect = fz_apdu_disconnect,
    .logic_channel_open = fz_apdu_open,
    .logic_channel_close = fz_apdu_close,
    .transmit = fz_apdu_transmit,
};

static const struct euicc_http_interface fz_http_if = {
    .transmit = fz_http_transmit,
};

/* Touch the server status strings libeuicc copies out of the response (3ff35594). */
static inline size_t fz_touch_status(struct euicc_ctx *ctx) {
    return strlen(ctx->http.status.subjectCode) + strlen(ctx->http.status.reasonCode)
           + strlen(ctx->http.status.subjectIdentifier) + strlen(ctx->http.status.message);
}
