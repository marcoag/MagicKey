#ifndef TRANSPORT_CTAPHID_H
#define TRANSPORT_CTAPHID_H

#include <stdbool.h>
#include <stdint.h>

/*
 * CTAPHID: the FIDO transport over the HID interface.
 *
 * STATUS: stub. ctaphid_task() drops the reports it receives. The real
 * transport implements the CTAPHID framing (INIT, PING, MSG, CBOR, CANCEL,
 * KEEPALIVE, WINK, ERROR, channel allocation) in ctaphid.c and hands
 * complete messages to the two hooks below.
 *
 * Messages are limited to CTAPHID_MAX_MESSAGE bytes in both directions,
 * less than the 7609 bytes the protocol allows; longer requests are
 * answered with CTAP1_ERR_INVALID_LENGTH.
 */

#define CTAPHID_MAX_MESSAGE 1200

/* Capability flags of the INIT response */
#define CTAPHID_CAP_WINK 0x01
#define CTAPHID_CAP_CBOR 0x04
#define CTAPHID_CAP_NMSG 0x08

/* Status byte of a KEEPALIVE message */
#define CTAPHID_STATUS_PROCESSING 1
#define CTAPHID_STATUS_UPNEEDED 2

/* Status bytes and status words of the default hooks */
#define CTAP1_ERR_INVALID_COMMAND 0x01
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

/*
 * Capability flags announced in the INIT response. ctaphid_init() derives
 * them from the hooks that are linked: CBOR if a feature defines
 * ctap2_handle_cbor(), NMSG if no feature defines u2f_handle_apdu(). A
 * feature may change them in its init hook.
 */
extern uint8_t ctaphid_capabilities;

void ctaphid_init(void);

/* Processes received reports. Called on every pass of the main loop. */
void ctaphid_task(void);

/*
 * Sends a KEEPALIVE message with the given status on the channel of the
 * request in progress, at most once every 100 ms, and looks at incoming
 * reports for a CANCEL of that request (on which it calls ui_cancel()).
 * Does nothing when no request is in progress.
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
