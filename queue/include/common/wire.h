#ifndef WIRE_H
#define WIRE_H

#include <stddef.h>
#include <stdint.h>

#include "common/protocol.h"

#define DS_WIRE_MAGIC "DSW1"
#define DS_WIRE_MAGIC_LEN 4U
#define DS_WIRE_VERSION 1U

#define DS_WIRE_PREFIX_SIZE 8U
#define DS_WIRE_MIN_BODY_SIZE 64U
#define DS_WIRE_MAX_BODY_SIZE \
    (DS_WIRE_MIN_BODY_SIZE + (MAX_NAME - 1U) + (MAX_NAME - 1U) + (MAX_TEXT - 1U) + MAX_WIRE_PAYLOAD)

/* Compute exact serialized wire frame length in bytes, or 0 if invalid. */
size_t ds_wire_encoded_size(const struct qmsg *msg);

/*
 * Encode msg (plus msg->payload_len bytes from payload when > 0) into dst.
 * Returns 0 on success, -1 on invalid arguments or insufficient dst_cap.
 */
int ds_wire_encode_into(const struct qmsg *msg, const void *payload,
                        uint8_t *dst, size_t dst_cap, size_t *out_len);

/* Validate the 8-byte frame prefix ("DSW1" + body_len) and extract body_len. */
int ds_wire_parse_prefix(const uint8_t prefix[DS_WIRE_PREFIX_SIZE], uint32_t *out_body_len);

/*
 * Decode serialized frame body into out_msg.
 * When out_payload != NULL and out_msg->payload_len > 0, allocates (payload_len + 1)
 * bytes, copies the raw payload, and NUL-terminates it; caller owns *out_payload.
 * Returns 0 on success, -1 on malformed or out-of-range frame data.
 */
int ds_wire_decode_body(const uint8_t *body, size_t body_len,
                        struct qmsg *out_msg, uint8_t **out_payload);

#endif
