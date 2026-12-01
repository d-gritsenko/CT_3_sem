#define _DEFAULT_SOURCE

#include "common/wire.h"

#include <stdlib.h>
#include <string.h>

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (56 - i * 8)) & 0xFFU);
    }
}

static uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

static size_t bounded_cstr_len(const char *s, size_t max_bytes) {
    const void *nul = memchr(s, '\0', max_bytes);
    if (nul != NULL) {
        return (size_t)((const char *)nul - s);
    }
    return max_bytes > 0 ? (max_bytes - 1U) : 0U;
}

static int wire_measure(const struct qmsg *msg, size_t *nlen, size_t *snlen,
                        size_t *tlen, size_t *body_len) {
    if (msg == NULL || msg->payload_len > MAX_WIRE_PAYLOAD) {
        return -1;
    }
    size_t nl = bounded_cstr_len(msg->name, MAX_NAME);
    size_t snl = bounded_cstr_len(msg->sender_name, MAX_NAME);
    size_t tl = bounded_cstr_len(msg->text, MAX_TEXT);
    size_t bl = DS_WIRE_MIN_BODY_SIZE + nl + snl + tl + (size_t)msg->payload_len;
    if (bl > DS_WIRE_MAX_BODY_SIZE) {
        return -1;
    }
    if (nlen != NULL) *nlen = nl;
    if (snlen != NULL) *snlen = snl;
    if (tlen != NULL) *tlen = tl;
    if (body_len != NULL) *body_len = bl;
    return 0;
}

size_t ds_wire_encoded_size(const struct qmsg *msg) {
    size_t body_len = 0;
    if (wire_measure(msg, NULL, NULL, NULL, &body_len) != 0) {
        return 0;
    }
    return DS_WIRE_PREFIX_SIZE + body_len;
}

int ds_wire_encode_into(const struct qmsg *msg, const void *payload,
                        uint8_t *dst, size_t dst_cap, size_t *out_len) {
    if (dst == NULL || (msg != NULL && msg->payload_len > 0 && payload == NULL)) {
        return -1;
    }
    size_t nlen = 0, snlen = 0, tlen = 0, body_len = 0;
    if (wire_measure(msg, &nlen, &snlen, &tlen, &body_len) != 0) {
        return -1;
    }
    size_t total = DS_WIRE_PREFIX_SIZE + body_len;
    if (dst_cap < total) {
        return -1;
    }

    memcpy(dst, DS_WIRE_MAGIC, DS_WIRE_MAGIC_LEN);
    put_be32(dst + 4, (uint32_t)body_len);

    uint8_t *b = dst + DS_WIRE_PREFIX_SIZE;
    put_be16(b + 0, (uint16_t)DS_WIRE_VERSION);
    put_be32(b + 2, (uint32_t)msg->cmd);
    put_be64(b + 6, msg->req_id);
    put_be64(b + 14, (uint64_t)(int64_t)msg->sender_id);
    put_be64(b + 22, msg->session_token);
    put_be64(b + 30, (uint64_t)(int64_t)msg->target_id);
    put_be64(b + 38, (uint64_t)(int64_t)msg->msg_id);
    put_be64(b + 46, (uint64_t)(int64_t)msg->timestamp);
    put_be32(b + 54, msg->payload_len);
    put_be16(b + 58, (uint16_t)nlen);
    put_be16(b + 60, (uint16_t)snlen);
    put_be16(b + 62, (uint16_t)tlen);

    size_t pos = DS_WIRE_MIN_BODY_SIZE;
    if (nlen > 0) {
        memcpy(b + pos, msg->name, nlen);
        pos += nlen;
    }
    if (snlen > 0) {
        memcpy(b + pos, msg->sender_name, snlen);
        pos += snlen;
    }
    if (tlen > 0) {
        memcpy(b + pos, msg->text, tlen);
        pos += tlen;
    }
    if (msg->payload_len > 0) {
        memcpy(b + pos, payload, msg->payload_len);
        pos += msg->payload_len;
    }

    if (out_len != NULL) {
        *out_len = total;
    }
    return 0;
}

int ds_wire_parse_prefix(const uint8_t prefix[DS_WIRE_PREFIX_SIZE], uint32_t *out_body_len) {
    if (prefix == NULL || out_body_len == NULL) {
        return -1;
    }
    if (memcmp(prefix, DS_WIRE_MAGIC, DS_WIRE_MAGIC_LEN) != 0) {
        return -1;
    }
    uint32_t blen = get_be32(prefix + 4);
    if (blen < DS_WIRE_MIN_BODY_SIZE || blen > DS_WIRE_MAX_BODY_SIZE) {
        return -1;
    }
    *out_body_len = blen;
    return 0;
}

int ds_wire_decode_body(const uint8_t *body, size_t body_len,
                        struct qmsg *out_msg, uint8_t **out_payload) {
    if (out_payload != NULL) {
        *out_payload = NULL;
    }
    if (body == NULL || out_msg == NULL ||
        body_len < DS_WIRE_MIN_BODY_SIZE || body_len > DS_WIRE_MAX_BODY_SIZE) {
        return -1;
    }

    uint16_t ver = get_be16(body + 0);
    if (ver != DS_WIRE_VERSION) {
        return -1;
    }

    int32_t cmd = (int32_t)get_be32(body + 2);
    uint64_t req_id = get_be64(body + 6);
    int64_t sender_id = (int64_t)get_be64(body + 14);
    uint64_t session_token = get_be64(body + 22);
    int64_t target_id = (int64_t)get_be64(body + 30);
    int64_t msg_id = (int64_t)get_be64(body + 38);
    int64_t timestamp = (int64_t)get_be64(body + 46);
    uint32_t plen = get_be32(body + 54);
    uint16_t nlen = get_be16(body + 58);
    uint16_t snlen = get_be16(body + 60);
    uint16_t tlen = get_be16(body + 62);

    if (nlen >= MAX_NAME || snlen >= MAX_NAME || tlen >= MAX_TEXT || plen > MAX_WIRE_PAYLOAD) {
        return -1;
    }

    size_t expected = DS_WIRE_MIN_BODY_SIZE + (size_t)nlen + (size_t)snlen + (size_t)tlen + (size_t)plen;
    if (expected != body_len) {
        return -1;
    }

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->cmd = cmd;
    out_msg->payload_len = plen;
    out_msg->req_id = req_id;
    out_msg->sender_id = (long)sender_id;
    out_msg->session_token = session_token;
    out_msg->target_id = (long)target_id;
    out_msg->msg_id = (long)msg_id;
    out_msg->timestamp = (long)timestamp;

    size_t pos = DS_WIRE_MIN_BODY_SIZE;
    if (nlen > 0) {
        if (memchr(body + pos, '\0', nlen) != NULL) return -1;
        memcpy(out_msg->name, body + pos, nlen);
        out_msg->name[nlen] = '\0';
        pos += nlen;
    }
    if (snlen > 0) {
        if (memchr(body + pos, '\0', snlen) != NULL) return -1;
        memcpy(out_msg->sender_name, body + pos, snlen);
        out_msg->sender_name[snlen] = '\0';
        pos += snlen;
    }
    if (tlen > 0) {
        if (memchr(body + pos, '\0', tlen) != NULL) return -1;
        memcpy(out_msg->text, body + pos, tlen);
        out_msg->text[tlen] = '\0';
        pos += tlen;
    }

    if (out_payload != NULL && plen > 0) {
        uint8_t *p = malloc((size_t)plen + 1U);
        if (p == NULL) {
            return -1;
        }
        memcpy(p, body + pos, plen);
        p[plen] = '\0';
        *out_payload = p;
    }

    return 0;
}
