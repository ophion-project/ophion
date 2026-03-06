/*
 * fuzz/fuzz_wsframe.c - libFuzzer harness for WebSocket frame header parsing.
 *
 * Fuzzes the WebSocket frame header dispatch logic from wsockd/wsockd.c:
 * opcode extraction, RSV-bit validation, payload-length type selection
 * (short / 16-bit extended / 64-bit extended), and masking key handling.
 *
 * The functions under test are adapted from wsockd/wsockd.c so that this
 * file compiles standalone without the wsockd/libop build tree.
 *
 * Build:
 *   clang -fsanitize=fuzzer,address -O1 -g \
 *       -o fuzz_wsframe fuzz/fuzz_wsframe.c
 *
 * Run:
 *   ./fuzz_wsframe [corpus/] [-max_len=32768]
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

/* -------------------------------------------------------------------------
 * WebSocket constants — from wsockd/wsockd.c
 * ---------------------------------------------------------------------- */

#define WEBSOCKET_MASK_LENGTH                        4
#define WEBSOCKET_MAX_UNEXTENDED_PAYLOAD_DATA_LENGTH 125

#define WEBSOCKET_OPCODE_CONT_FRAME   0x0
#define WEBSOCKET_OPCODE_TEXT_FRAME   0x1
#define WEBSOCKET_OPCODE_BINARY_FRAME 0x2
#define WEBSOCKET_OPCODE_CLOSE_FRAME  0x8
#define WEBSOCKET_OPCODE_PING_FRAME   0x9
#define WEBSOCKET_OPCODE_PONG_FRAME   0xA

/* RFC 6455 close codes */
#define WS_CLOSE_NORMAL          1000
#define WS_CLOSE_PROTOCOL_ERROR  1002

/* -------------------------------------------------------------------------
 * Frame header structure — from wsockd/wsockd.c
 * ---------------------------------------------------------------------- */

typedef struct {
	uint8_t opcode_rsv_fin;       /* FIN[7], RSV1-3[6:4], opcode[3:0] */
	uint8_t payload_length_mask;  /* MASK[7], payload_length[6:0] */
} ws_frame_hdr_t;

/* -------------------------------------------------------------------------
 * ws_frame_unmask — XOR payload bytes with the 4-byte masking key.
 * Adapted from wsockd/wsockd.c.
 * ---------------------------------------------------------------------- */

static void
ws_frame_unmask(char *msg, size_t msglen, const uint8_t *mask)
{
	for (size_t i = 0; i < msglen; i++)
		msg[i] ^= mask[i % WEBSOCKET_MASK_LENGTH];
}

/* -------------------------------------------------------------------------
 * Frame parse result codes (internal to this fuzz harness)
 * ---------------------------------------------------------------------- */

typedef enum {
	WS_PARSE_OK      =  0,
	WS_PARSE_SHORT   = -1,  /* not enough input bytes */
	WS_PARSE_RSV     = -2,  /* non-zero RSV bits */
	WS_PARSE_TOOLONG = -3,  /* 64-bit length too large to handle */
	WS_PARSE_CLOSE   = -4,  /* CLOSE frame */
} ws_parse_result_t;

/* -------------------------------------------------------------------------
 * ws_parse_frame
 *
 * Parses a WebSocket frame from the byte stream [data, data+size).
 * Exercises the same dispatch logic as conn_mod_process() in wsockd.c:
 *   - opcode extraction
 *   - RSV-bit validation (must be zero)
 *   - payload length decoding (7-bit / 16-bit / 64-bit)
 *   - optional mask key extraction and application
 *
 * Returns ws_parse_result_t; *consumed is set to the number of bytes
 * consumed (header + extended length + mask + payload) on WS_PARSE_OK.
 * ---------------------------------------------------------------------- */

static ws_parse_result_t
ws_parse_frame(const uint8_t *data, size_t size, size_t *consumed,
               char *payload_out, size_t payload_out_cap)
{
	/* Need at least the 2-byte header */
	if (size < 2)
		return WS_PARSE_SHORT;

	ws_frame_hdr_t hdr;
	hdr.opcode_rsv_fin      = data[0];
	hdr.payload_length_mask = data[1];

	int    masked   = (hdr.payload_length_mask >> 7) == 1;
	int    opcode   = hdr.opcode_rsv_fin & 0x0F;
	int    rsv      = (hdr.opcode_rsv_fin >> 4) & 0x07;
	size_t raw_len  = hdr.payload_length_mask & 0x7F;

	/* RSV bits must be zero */
	if (rsv != 0)
		return WS_PARSE_RSV;

	/* CLOSE frame — valid but we stop here */
	if (opcode == WEBSOCKET_OPCODE_CLOSE_FRAME)
		return WS_PARSE_CLOSE;

	size_t pos = 2;
	size_t payload_len;

	/* Decode extended payload length */
	if (raw_len == 126)
	{
		if (pos + 2 > size)
			return WS_PARSE_SHORT;
		payload_len = ((size_t)data[pos] << 8) | (size_t)data[pos + 1];
		pos += 2;
	}
	else if (raw_len == 127)
	{
		if (pos + 8 > size)
			return WS_PARSE_SHORT;
		uint64_t len64 = 0;
		for (int i = 0; i < 8; i++)
			len64 = (len64 << 8) | data[pos + i];
		pos += 8;
		/* Reject lengths that would be absurd to allocate */
		if (len64 > 0x100000u)   /* 1 MiB cap for the fuzzer */
			return WS_PARSE_TOOLONG;
		payload_len = (size_t)len64;
	}
	else
	{
		payload_len = raw_len;
	}

	/* Masking key */
	uint8_t maskval[WEBSOCKET_MASK_LENGTH] = {0, 0, 0, 0};
	if (masked)
	{
		if (pos + WEBSOCKET_MASK_LENGTH > size)
			return WS_PARSE_SHORT;
		memcpy(maskval, data + pos, WEBSOCKET_MASK_LENGTH);
		pos += WEBSOCKET_MASK_LENGTH;
	}

	/* Payload */
	if (pos + payload_len > size)
		return WS_PARSE_SHORT;

	/* Copy and optionally unmask into the output buffer */
	size_t copy_len = payload_len;
	if (copy_len > payload_out_cap - 1)
		copy_len = payload_out_cap - 1;

	memcpy(payload_out, data + pos, copy_len);
	payload_out[copy_len] = '\0';

	if (masked)
		ws_frame_unmask(payload_out, copy_len, maskval);

	*consumed = pos + payload_len;
	return WS_PARSE_OK;
}

/* -------------------------------------------------------------------------
 * libFuzzer entry point
 * ---------------------------------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2 || size > 131072)
		return 0;

	char payload[4096];
	size_t consumed = 0;
	const uint8_t *p   = data;
	size_t         rem = size;

	/*
	 * Process frames in a loop until we run out of input or hit an
	 * incomplete frame.  This simulates the conn_mod_process() loop.
	 */
	while (rem >= 2)
	{
		ws_parse_result_t r = ws_parse_frame(p, rem, &consumed,
		                                     payload, sizeof(payload));
		if (r != WS_PARSE_OK)
			break;

		if (consumed == 0 || consumed > rem)
			break;

		p   += consumed;
		rem -= consumed;
	}

	return 0;
}
