#ifndef TRANSPORT_CTAPHID_H
#define TRANSPORT_CTAPHID_H

#include <stdbool.h>
#include <stdint.h>

/*
 * CTAPHID: the FIDO transport over the HID interface.
 *
 * ctaphid.c implements the framing (INIT, PING, MSG, CBOR, CANCEL,
 * KEEPALIVE, WINK, ERROR, channel allocation, timeouts) and hands
 * complete messages to the two hooks below. One request is handled at a
 * time; while it is, other channels get the answer "busy".
 *
 * Messages are limited to CTAPHID_MAX_MESSAGE bytes in both directions,
 * less than the 7609 bytes the protocol allows; longer requests are
 * answered with CTAP1_ERR_INVALID_LENGTH.
 *
 * docs/transport.md has the details.
 */

#define CTAPHID_MAX_MESSAGE 1200

/* Capability flags of the INIT response */
#define CTAPHID_CAP_WINK 0x01
#define CTAPHID_CAP_CBOR 0x04
#define CTAPHID_CAP_NMSG 0x08

/* Status byte of a KEEPALIVE message */
#define CTAPHID_STATUS_PROCESSING 1
#define CTAPHID_STATUS_UPNEEDED 2

/* Commands, with the bit that marks an initialization packet */
#define CTAPHID_PING 0x81
#define CTAPHID_MSG 0x83
#define CTAPHID_LOCK 0x84
#define CTAPHID_INIT 0x86
#define CTAPHID_WINK 0x88
#define CTAPHID_CBOR 0x90
#define CTAPHID_CANCEL 0x91
#define CTAPHID_KEEPALIVE 0xbb
#define CTAPHID_ERROR 0xbf

/* Error codes of an ERROR message; the first is also a CTAP2 status */
#define CTAP1_ERR_INVALID_COMMAND 0x01
#define CTAP1_ERR_INVALID_PARAMETER 0x02
#define CTAP1_ERR_INVALID_LENGTH 0x03
#define CTAP1_ERR_INVALID_SEQ 0x04
#define CTAP1_ERR_TIMEOUT 0x05
#define CTAP1_ERR_CHANNEL_BUSY 0x06
#define CTAP1_ERR_INVALID_CHANNEL 0x0b
#define CTAP1_ERR_OTHER 0x7f

/* Status word of the default U2F hook */
#define U2F_SW_INS_NOT_SUPPORTED 0x6d00

/*
 * Hook of the U2F feature (CTAPHID_MSG). req is a raw U2F APDU of req_len
 * bytes. The response data followed by the two status word bytes is
 * written to resp, at most resp_max bytes; the return value is its length
 * (at least 2). The default, used when no feature defines the hook,
 * answers with the status word 0x6D00.
 */
uint16_t u2f_handle_apdu(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max);

/*
 * Hook of the FIDO2 feature (CTAPHID_CBOR). req is the CTAP2 command byte
 * followed by its CBOR parameters. The status byte followed by the CBOR
 * response is written to resp, at most resp_max bytes; the return value
 * is its length (at least 1). The default answers with
 * CTAP1_ERR_INVALID_COMMAND.
 *
 * Both hooks are called from the main loop and may block (ui_confirm(),
 * crypto). req and resp do not overlap. req_len and resp_max are at most
 * CTAPHID_MAX_MESSAGE.
 */
uint16_t ctap2_handle_cbor(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max);

/* Version numbers of the INIT response */
#define CTAPHID_PROTOCOL_VERSION 2
#define CTAPHID_DEVICE_VERSION_MAJOR 0
#define CTAPHID_DEVICE_VERSION_MINOR 1
#define CTAPHID_DEVICE_VERSION_BUILD 0

/*
 * A request whose packets stop coming is given up after this time, with
 * the error CTAP1_ERR_TIMEOUT.
 */
#define CTAPHID_TRANSACTION_TIMEOUT_MS 500
/* Longest wait for the host to fetch one report of an answer */
#define CTAPHID_SEND_TIMEOUT_MS 500
/* Shortest time between two KEEPALIVE messages with the same status */
#define CTAPHID_KEEPALIVE_MS 100
/* How long the display shows a WINK */
#define CTAPHID_WINK_MS 1500

/*
 * Capability flags announced in the INIT response. ctaphid_init() derives
 * them from the hooks that are linked: CBOR if a feature defines
 * ctap2_handle_cbor(), NMSG if no feature defines u2f_handle_apdu(); WINK
 * is always set. A feature may change them in its init hook: a MSG is
 * refused while NMSG is set, a CBOR while CBOR is not.
 */
extern uint8_t ctaphid_capabilities;

void ctaphid_init(void);

/*
 * Processes received reports; a request that is complete is handled and
 * answered before the call returns. Called on every pass of the main
 * loop.
 */
void ctaphid_task(void);

/*
 * Sends a KEEPALIVE message with the given status on the channel of the
 * request in progress: at once on the first call and when the status
 * changes, otherwise at most once every 100 ms. Also looks at incoming
 * reports: a CANCEL of the request in progress calls ui_cancel(), other
 * channels are told that the device is busy. Does nothing when no request
 * is in progress, that is outside the two hooks.
 */
void ctaphid_keepalive(uint8_t status);

/*
 * The two common cases as functions without arguments, to be passed to
 * ui_confirm() as the idle callback.
 */
void ctaphid_keepalive_upneeded(void);
void ctaphid_keepalive_processing(void);

/*
 * True if the host has cancelled the request in progress. Reset when the
 * next request starts.
 */
bool ctaphid_cancelled(void);

#endif /* TRANSPORT_CTAPHID_H */
