#ifndef TRANSPORT_CCID_H
#define TRANSPORT_CCID_H

#include <stdbool.h>
#include <stdint.h>

#include "usb/usb.h"

/*
 * CCID: the smart card transport, and the ISO 7816-4 dispatcher that
 * routes APDUs to the applets.
 *
 * ccid.c implements:
 *  - The CCID messages PC_to_RDR_IccPowerOn, IccPowerOff, GetSlotStatus,
 *    XfrBlock, GetParameters, SetParameters, ResetParameters and Abort,
 *    with short and extended APDU level exchange (as announced in
 *    dwFeatures of the class descriptor), one slot, card always present.
 *    Other messages are answered as not supported.
 *  - The dispatcher: SELECT by AID (INS 0xA4, P1 0x04) picks the applet;
 *    command chaining (CLA bit 0x10) and GET RESPONSE (INS 0xC0, status
 *    61xx) are handled there, so an applet always sees one complete
 *    command and may return a response of up to CCID_RESP_MAX bytes
 *    regardless of Le. Logical channels are refused.
 *
 * docs/transport.md has the details.
 */

/* Largest command data field, also after joining chained commands */
#define CCID_DATA_MAX 2048
/* Largest command APDU: 7 header bytes, data, 2 bytes Le */
#define CCID_APDU_MAX (CCID_DATA_MAX + 9)
/* Largest response data, without the status word */
#define CCID_RESP_MAX 2048

#if CCID_APDU_MAX + 10 != USB_CCID_MAX_MESSAGE
#error "USB_CCID_MAX_MESSAGE in usb/usb.h does not match the CCID buffers"
#endif

/* Status words */
#define SW_OK 0x9000
#define SW_BYTES_REMAINING 0x6100 /* low byte: how many, 0 for 256+ */
#define SW_WRONG_LENGTH 0x6700
#define SW_LOGICAL_CHANNEL 0x6881
#define SW_LAST_COMMAND_EXPECTED 0x6883
#define SW_SECURITY_STATUS 0x6982
#define SW_CONDITIONS_NOT_SATISFIED 0x6985
#define SW_WRONG_DATA 0x6a80
#define SW_FILE_NOT_FOUND 0x6a82
#define SW_WRONG_P1P2 0x6a86
#define SW_INS_NOT_SUPPORTED 0x6d00
#define SW_CLA_NOT_SUPPORTED 0x6e00
#define SW_UNKNOWN 0x6f00

/* Longest wait for the host to fetch one packet of an answer */
#define CCID_SEND_TIMEOUT_MS 1000
/* Shortest time between two time extension requests */
#define CCID_WTX_MS 1000

/* The answer to reset, see ccid.c */
#define CCID_ATR_SIZE 14
extern const uint8_t ccid_atr[CCID_ATR_SIZE];

/* A complete command APDU */
typedef struct {
	uint8_t cla, ins, p1, p2;
	const uint8_t *data; /* command data, lc bytes */
	uint16_t lc;
	uint32_t le; /* expected response length, 0 if absent, max 65536 */
} apdu_t;

/*
 * An applet. All functions are called from the main loop.
 *
 * select() is called when the applet is selected, before process() sees
 * the SELECT command itself; deselect() when another applet is selected,
 * the card is powered off or reset. Both may be NULL.
 *
 * process() handles one command of the selected applet, including the
 * SELECT that selected it (to return the select response). It writes up
 * to resp_max (CCID_RESP_MAX) bytes of response data to resp, stores the
 * count in *resp_len and returns the status word. The CLA bits for
 * chaining are already removed. It may block (ui_confirm() with
 * ccid_keepalive as idle callback, crypto).
 *
 * The command, cmd->data included, is only valid during the call: the
 * dispatcher overwrites it afterwards, and the response buffer once the
 * response has been fetched.
 */
typedef struct {
	const uint8_t *aid;
	uint8_t aid_len;
	void (*select)(void);
	void (*deselect)(void);
	uint16_t (*process)(const apdu_t *cmd, uint8_t *resp,
			uint16_t resp_max, uint16_t *resp_len); /* returns SW */
} applet_t;

/*
 * The applets, in the order in which a partial name is matched: oath,
 * openpgp, piv, otp. A feature defines its object in its own directory;
 * the dispatcher refers to them as weak symbols and skips the ones that
 * are not linked.
 */
extern const applet_t applet_oath;
extern const applet_t applet_openpgp;
extern const applet_t applet_piv;
extern const applet_t applet_otp;

void ccid_init(void);

/*
 * Processes received packets; a command that is complete is handled and
 * answered before the call returns. Called on every pass of the main
 * loop.
 */
void ccid_task(void);

/*
 * Asks the host for more time for the command in progress (a time
 * extension, sent at most once per second). For use as the idle callback
 * of ui_confirm() and in long computations. If the host aborts the
 * command meanwhile, ui_cancel() is called. Does nothing when no command
 * is in progress, that is outside process() of an applet.
 */
void ccid_keepalive(void);

/*
 * Sends one time extension request at once, whenever the last one went
 * out, and starts the second of ccid_keepalive() anew. The host then
 * waits multiplier block waiting times (11.4 s each, see the answer to
 * reset) from that moment; 0 counts as 1. For the moment before a
 * computation that cannot call ccid_keepalive() for longer than one
 * waiting time may take. Waits up to CCID_SEND_TIMEOUT_MS for the host to
 * fetch the request. Does not look for an abort. Does nothing outside
 * process() of an applet.
 */
void ccid_extend(uint8_t multiplier);

/* The linked applets: their number, and the i-th of them (NULL if none). */
int ccid_applet_count(void);
const applet_t *ccid_applet_get(int i);

/*
 * The linked applet whose AID is a prefix of (or equal to) the given one,
 * or NULL.
 */
const applet_t *ccid_applet_find(const uint8_t *aid, uint8_t aid_len);

#endif /* TRANSPORT_CCID_H */
