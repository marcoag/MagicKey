/*
 * CCID transport and ISO 7816-4 dispatcher, see ccid.h and
 * docs/transport.md. Follows the CCID specification, revision 1.1.
 */
#include <stddef.h>
#include <string.h>

#include "core/time.h"
#include "core/ui.h"
#include "core/ui_ext.h"
#include "core/wipe.h"
#include "transport/ccid.h"
#include "usb/usb.h"

#define CCID_HEADER 10

/* Messages from the host */
#define PC_SET_PARAMETERS 0x61
#define PC_ICC_POWER_ON 0x62
#define PC_ICC_POWER_OFF 0x63
#define PC_GET_SLOT_STATUS 0x65
#define PC_SECURE 0x69
#define PC_ESCAPE 0x6b
#define PC_GET_PARAMETERS 0x6c
#define PC_RESET_PARAMETERS 0x6d
#define PC_XFR_BLOCK 0x6f
#define PC_ABORT 0x72
#define PC_SET_RATE_AND_CLOCK 0x73

/* Messages to the host */
#define RDR_NOTIFY_SLOT_CHANGE 0x50
#define RDR_DATA_BLOCK 0x80
#define RDR_SLOT_STATUS 0x81
#define RDR_PARAMETERS 0x82
#define RDR_ESCAPE 0x83
#define RDR_RATE_AND_CLOCK 0x84

/* bStatus: state of the card in bits 0-1, of the command in bits 6-7 */
#define ICC_ACTIVE 0x00
#define ICC_INACTIVE 0x01
#define ICC_ABSENT 0x02
#define CMD_FAILED 0x40
#define CMD_TIME_EXTENSION 0x80

/* bError of a failed command: a reason, or the offset of the bad field */
#define ERR_CMD_NOT_SUPPORTED 0x00
#define ERR_BAD_LENGTH 0x01
#define ERR_BAD_SLOT 0x05
#define ERR_BAD_PROTOCOL 0x07
#define ERR_BAD_LEVEL 0x08
#define ERR_ICC_MUTE 0xfe
#define ERR_CMD_ABORTED 0xff

#define PROTOCOL_T1 1
#define T1_PARAMETERS_SIZE 7

#define INS_MANAGE_CHANNEL 0x70
#define INS_SELECT 0xa4
#define INS_GET_RESPONSE 0xc0

#define CLA_PROPRIETARY 0x80
#define CLA_FURTHER 0x40 /* interindustry, logical channels 4 to 19 */
#define CLA_CHAINING 0x10
#define CLA_CHANNEL_MASK 0x03

#define AID_MAX 16

/* Tries without waiting before send_packet() starts to sleep */
#define SEND_SPIN 1000

/*
 * The answer to reset of a T=1 card:
 *
 *   3B  TS   direct convention
 *   87  T0   TD1 follows, 7 historical bytes
 *   81  TD1  TD2 follows, protocol T=1
 *   31  TD2  TA3 and TB3 follow, protocol T=1
 *   FE  TA3  IFSC 254
 *   75  TB3  BWI 7, CWI 5
 *   80       historical bytes: compact TLV objects follow
 *   31 C1    card service data: selection by full and by partial DF
 *            name, no MF
 *   73 C0 01 C0   card capabilities: selection by full and by partial DF
 *            name; data unit of one byte; command chaining, extended Lc
 *            and Le, no logical channels
 *   BE  TCK  makes the XOR of T0 to TCK zero
 *
 * IFSC and CWI follow what Gnuk and Pico Keys announce for T=1. BWI 7
 * makes the block waiting time 11.4 s at the 4 MHz of the descriptor
 * (BWI 5: 2.9 s), so that an RSA 2048 operation, which cannot be
 * interrupted, fits into one. The historical bytes state what the
 * dispatcher below implements.
 */
const uint8_t ccid_atr[CCID_ATR_SIZE] = {
	0x3b, 0x87, 0x81, 0x31, 0xfe, 0x75,
	0x80, 0x31, 0xc1, 0x73, 0xc0, 0x01, 0xc0,
	0xbe,
};

/*
 * T=1 parameters, matching the answer to reset: Fi/Di 372/1, LRC and
 * direct convention, no extra guard time, BWI 7 and CWI 5, clock never
 * stopped, IFSC 254, NAD 0.
 */
static const uint8_t t1_parameters[T1_PARAMETERS_SIZE] = {
	0x11, 0x10, 0x00, 0x75, 0x00, 0xfe, 0x00,
};

/*
 * Weak references to the applets: an applet that is not linked has the
 * address 0. The attribute is only on these local declarations.
 */
extern const applet_t applet_oath __attribute__((weak));
extern const applet_t applet_openpgp __attribute__((weak));
extern const applet_t applet_piv __attribute__((weak));
extern const applet_t applet_otp __attribute__((weak));

static const applet_t *const applets[] = {
	&applet_oath,
	&applet_openpgp,
	&applet_piv,
	&applet_otp,
};

#define APPLET_SLOTS ((int)(sizeof(applets) / sizeof(applets[0])))

/*
 * The message being received. While a command chain is collected, its
 * data so far occupies the start of the buffer (card.chain_len bytes)
 * and the message is received behind it.
 */
static uint8_t msg_buf[USB_CCID_MAX_MESSAGE];
/* Response data of the applet, kept for GET RESPONSE */
static uint8_t resp_buf[CCID_RESP_MAX];

static struct {
	uint32_t len; /* received so far, 0: between messages */
	uint32_t total; /* header and data, as the header says */
	bool too_long;
} rx;

static struct {
	bool active; /* powered on */
	const applet_t *applet; /* the selected one */
	/* Command chain in progress */
	bool chaining;
	uint8_t chain_ins, chain_p1, chain_p2;
	uint16_t chain_len;
	/* Rest of a response, for GET RESPONSE */
	uint16_t resp_off, resp_left;
	uint16_t resp_sw;
} card;

/* The command an applet is working on */
static struct {
	bool active;
	uint8_t seq;
	uint32_t wtx_ms;
} run;

static bool was_configured;
static bool notify_pending;
/* After the request ABORT, until the message Abort with this number */
static bool aborting;
static uint8_t abort_seq;

int ccid_applet_count(void)
{
	int n = 0;

	for (int i = 0; i < APPLET_SLOTS; i++) {
		if (applets[i])
			n++;
	}
	return n;
}

const applet_t *ccid_applet_get(int index)
{
	for (int i = 0; i < APPLET_SLOTS; i++) {
		if (applets[i] && index-- == 0)
			return applets[i];
	}
	return NULL;
}

const applet_t *ccid_applet_find(const uint8_t *aid, uint8_t aid_len)
{
	for (int i = 0; i < APPLET_SLOTS; i++) {
		const applet_t *a = applets[i];

		if (!a || a->aid_len == 0 || a->aid_len > aid_len)
			continue;
		if (memcmp(a->aid, aid, a->aid_len) == 0)
			return a;
	}
	return NULL;
}

/* Card state */

static void chain_reset(void)
{
	card.chaining = false;
	card.chain_len = 0;
}

/*
 * Power off or reset: nothing is selected afterwards, and what was left
 * of a command chain and of a response is overwritten.
 */
static void card_reset(void)
{
	if (card.applet && card.applet->deselect)
		card.applet->deselect();
	card.applet = NULL;
	card.resp_left = 0;
	wipe(msg_buf, card.chain_len);
	wipe(resp_buf, sizeof(resp_buf));
	chain_reset();
}

void ccid_init(void)
{
	memset(&rx, 0, sizeof(rx));
	memset(&card, 0, sizeof(card));
	memset(&run, 0, sizeof(run));
	was_configured = false;
	notify_pending = false;
	aborting = false;
}

/* Sending */

static bool send_packet(const uint8_t *packet, uint8_t len)
{
	uint32_t start;

	/* A bulk packet is fetched within a fraction of a millisecond */
	for (int i = 0; i < SEND_SPIN; i++) {
		if (usb_ccid_write(packet, len))
			return true;
	}
	start = millis();
	while (!usb_ccid_write(packet, len)) {
		if (!usb_configured())
			return false;
		if ((uint32_t)(millis() - start) >= CCID_SEND_TIMEOUT_MS)
			return false;
		delay_ms(1);
	}
	return true;
}

static uint8_t icc_status(void)
{
	return card.active ? ICC_ACTIVE : ICC_INACTIVE;
}

/*
 * Sends one message: the header, then data, then tail. Its last packet
 * is shorter than 64 bytes, empty if need be, which ends the transfer.
 */
static void send_message(uint8_t type, uint8_t seq, uint8_t status,
		uint8_t error, uint8_t param, const uint8_t *data,
		uint16_t len, const uint8_t *tail, uint8_t tail_len)
{
	uint32_t body = (uint32_t)len + tail_len;
	uint8_t packet[USB_PACKET_SIZE] = {
		type, body & 0xff, body >> 8, 0, 0, 0, seq, status, error,
		param,
	};
	uint32_t off = 0; /* in the body */
	uint8_t n = CCID_HEADER;

	for (;;) {
		while (n < USB_PACKET_SIZE && off < body) {
			if (off < len)
				packet[n++] = data[off];
			else
				packet[n++] = tail[off - len];
			off++;
		}
		if (!send_packet(packet, n))
			return;
		if (n < USB_PACKET_SIZE)
			return;
		n = 0;
	}
}

static void send_slot_status(uint8_t seq)
{
	send_message(RDR_SLOT_STATUS, seq, icc_status(), 0, 0, NULL, 0,
			NULL, 0);
}

static void send_failure(uint8_t type, uint8_t seq, uint8_t icc,
		uint8_t error)
{
	send_message(type, seq, CMD_FAILED | icc, error, 0, NULL, 0, NULL, 0);
}

static void send_parameters(uint8_t seq)
{
	send_message(RDR_PARAMETERS, seq, icc_status(), 0, PROTOCOL_T1,
			t1_parameters, sizeof(t1_parameters), NULL, 0);
}

/* The type of the answer that belongs to a message */
static uint8_t answer_type(uint8_t type)
{
	switch (type) {
	case PC_ICC_POWER_ON:
	case PC_XFR_BLOCK:
	case PC_SECURE:
		return RDR_DATA_BLOCK;
	case PC_GET_PARAMETERS:
	case PC_RESET_PARAMETERS:
	case PC_SET_PARAMETERS:
		return RDR_PARAMETERS;
	case PC_ESCAPE:
		return RDR_ESCAPE;
	case PC_SET_RATE_AND_CLOCK:
		return RDR_RATE_AND_CLOCK;
	default:
		return RDR_SLOT_STATUS;
	}
}

/* ISO 7816-4 */

/*
 * Splits a command APDU (cases 1 to 4, short and extended) into cmd.
 * Returns SW_OK or the status word to answer with.
 */
static uint16_t apdu_parse(const uint8_t *p, uint32_t n, apdu_t *cmd,
		bool *extended)
{
	uint32_t lc = 0, le = 0;

	*extended = false;
	if (n < 4)
		return SW_WRONG_LENGTH;
	cmd->cla = p[0];
	cmd->ins = p[1];
	cmd->p1 = p[2];
	cmd->p2 = p[3];
	cmd->data = p + 4;

	if (n == 4) {
		/* Case 1 */
	} else if (n == 5) {
		/* Case 2, short */
		le = p[4] ? p[4] : 256;
	} else if (p[4]) {
		/* Case 3 or 4, short */
		lc = p[4];
		cmd->data = p + 5;
		if (n == 6 + lc)
			le = p[n - 1] ? p[n - 1] : 256;
		else if (n != 5 + lc)
			return SW_WRONG_LENGTH;
	} else {
		if (n < 7)
			return SW_WRONG_LENGTH;
		*extended = true;
		lc = ((uint32_t)p[5] << 8) | p[6];
		if (n == 7) {
			/* Case 2, extended: that was Le */
			le = lc ? lc : 65536;
			lc = 0;
		} else {
			/* Case 3 or 4, extended */
			if (lc == 0)
				return SW_WRONG_LENGTH;
			cmd->data = p + 7;
			if (n == 9 + lc) {
				le = ((uint32_t)p[n - 2] << 8) | p[n - 1];
				if (le == 0)
					le = 65536;
			} else if (n != 7 + lc) {
				return SW_WRONG_LENGTH;
			}
		}
	}
	if (lc > CCID_DATA_MAX)
		return SW_WRONG_LENGTH;
	cmd->lc = lc;
	cmd->le = le;
	return SW_OK;
}

static bool aid_matches(const applet_t *a, const uint8_t *aid, uint8_t len)
{
	uint8_t n = a->aid_len < len ? a->aid_len : len;

	return a->aid_len && memcmp(a->aid, aid, n) == 0;
}

/*
 * The applet for a SELECT by AID. The requested name may be longer than
 * the AID of the applet (the applet registers the leading part) or
 * shorter (selection by partial name). With next, the search goes on
 * behind the selected applet.
 */
static const applet_t *select_find(const uint8_t *aid, uint16_t len,
		bool next)
{
	const applet_t *a;
	int i = 0;

	if (len == 0 || len > AID_MAX)
		return NULL;
	if (next && card.applet) {
		while ((a = ccid_applet_get(i++)) != NULL) {
			if (a == card.applet)
				break;
		}
	} else {
		a = ccid_applet_find(aid, len);
		if (a)
			return a;
	}
	while ((a = ccid_applet_get(i++)) != NULL) {
		if (aid_matches(a, aid, len))
			return a;
	}
	return NULL;
}

static uint16_t sw_remaining(void)
{
	return SW_BYTES_REMAINING |
		(card.resp_left < 256 ? card.resp_left : 0);
}

/*
 * Handles one command. The response data is out_len bytes at *out; the
 * return value is the status word.
 */
static uint16_t dispatch(apdu_t *cmd, bool extended, const uint8_t **out,
		uint16_t *out_len)
{
	bool interindustry = !(cmd->cla & CLA_PROPRIETARY);
	bool chained = interindustry && (cmd->cla & CLA_CHAINING);
	uint32_t le = cmd->le;
	uint16_t len = 0;
	uint16_t sw;

	*out = resp_buf;
	*out_len = 0;

	if (cmd->cla == 0xff) {
		chain_reset();
		return SW_CLA_NOT_SUPPORTED;
	}
	if (interindustry) {
		if ((cmd->cla & (CLA_FURTHER | CLA_CHANNEL_MASK)) ||
				cmd->ins == INS_MANAGE_CHANNEL) {
			chain_reset();
			return SW_LOGICAL_CHANNEL;
		}
		cmd->cla &= ~CLA_CHAINING;
	}

	if (interindustry && cmd->ins == INS_GET_RESPONSE && !chained) {
		chain_reset();
		if (!card.resp_left)
			return SW_CONDITIONS_NOT_SATISFIED;
		if (le == 0)
			le = 256;
		len = le < card.resp_left ? le : card.resp_left;
		*out = resp_buf + card.resp_off;
		*out_len = len;
		card.resp_off += len;
		card.resp_left -= len;
		return card.resp_left ? sw_remaining() : card.resp_sw;
	}
	/* Any other command gives up the rest of the last response */
	card.resp_left = 0;

	if (chained || card.chaining) {
		if (card.chaining && (cmd->ins != card.chain_ins ||
				cmd->p1 != card.chain_p1 ||
				cmd->p2 != card.chain_p2)) {
			chain_reset();
			return SW_LAST_COMMAND_EXPECTED;
		}
		if ((uint32_t)card.chain_len + cmd->lc > CCID_DATA_MAX) {
			chain_reset();
			return SW_WRONG_LENGTH;
		}
		memmove(msg_buf + card.chain_len, cmd->data, cmd->lc);
		card.chain_len += cmd->lc;
		if (chained) {
			card.chaining = true;
			card.chain_ins = cmd->ins;
			card.chain_p1 = cmd->p1;
			card.chain_p2 = cmd->p2;
			return SW_OK;
		}
		/* The last command of the chain: the applet sees it all */
		cmd->data = msg_buf;
		cmd->lc = card.chain_len;
		chain_reset();
	}

	if (interindustry && cmd->ins == INS_SELECT && cmd->p1 == 0x04) {
		const applet_t *a = select_find(cmd->data, cmd->lc,
				(cmd->p2 & 0x03) == 0x02);

		if (!a)
			return SW_FILE_NOT_FOUND;
		/* Also when it is selected again, as a card would */
		if (card.applet && card.applet->deselect)
			card.applet->deselect();
		card.applet = a;
		if (a->select)
			a->select();
	}

	if (!card.applet) {
		if (interindustry && cmd->ins == INS_SELECT)
			return SW_FILE_NOT_FOUND;
		return SW_INS_NOT_SUPPORTED;
	}

	run.active = true;
	run.wtx_ms = millis();
	sw = card.applet->process(cmd, resp_buf, CCID_RESP_MAX, &len);
	run.active = false;
	if (len > CCID_RESP_MAX)
		return SW_UNKNOWN;

	/*
	 * Without Le the response is not held back: hosts leave Le out
	 * and still expect the data, as T=1 cards deliver it.
	 */
	if (le == 0)
		le = extended ? 65536 : 256;
	if (len > le) {
		card.resp_off = le;
		card.resp_left = len - le;
		card.resp_sw = sw;
		*out_len = le;
		return sw_remaining();
	}
	*out_len = len;
	return sw;
}

/* CCID messages */

static void xfr_block(uint8_t *apdu, uint32_t len, uint8_t seq)
{
	apdu_t cmd;
	const uint8_t *out = resp_buf;
	uint16_t out_len = 0;
	uint8_t sw_bytes[2];
	bool extended;
	uint16_t sw;

	run.seq = seq;
	sw = apdu_parse(apdu, len, &cmd, &extended);
	if (sw == SW_OK)
		sw = dispatch(&cmd, extended, &out, &out_len);
	else
		chain_reset();

	/*
	 * The command has been dealt with, and it may have held a PIN or a
	 * key: its bytes go. Only the data of a chain that is still being
	 * collected stays, at the start of the buffer.
	 */
	wipe(msg_buf + card.chain_len,
			(size_t)(apdu + len - (msg_buf + card.chain_len)));

	if (aborting) {
		/* Aborted while the applet was working */
		card.resp_left = 0;
		send_failure(RDR_DATA_BLOCK, seq, icc_status(),
				ERR_CMD_ABORTED);
	} else {
		sw_bytes[0] = sw >> 8;
		sw_bytes[1] = sw & 0xff;
		send_message(RDR_DATA_BLOCK, seq, icc_status(), 0, 0, out,
				out_len, sw_bytes, sizeof(sw_bytes));
	}
	/* The response too, unless a part waits for GET RESPONSE */
	if (!card.resp_left)
		wipe(resp_buf, sizeof(resp_buf));
}

/* A message is complete: len bytes of data behind the header at msg. */
static void handle_message(uint8_t *msg, uint32_t len, bool bad_length)
{
	uint8_t type = msg[0];
	uint8_t slot = msg[5];
	uint8_t seq = msg[6];

	if (bad_length) {
		send_failure(answer_type(type), seq, icc_status(),
				ERR_BAD_LENGTH);
		return;
	}
	if (slot != 0) {
		send_failure(answer_type(type), seq, ICC_ABSENT, ERR_BAD_SLOT);
		return;
	}
	if (aborting) {
		if (type == PC_ABORT && seq == abort_seq) {
			aborting = false;
			send_slot_status(seq);
		} else {
			send_failure(answer_type(type), seq, icc_status(),
					ERR_CMD_ABORTED);
		}
		return;
	}

	switch (type) {
	case PC_ICC_POWER_ON:
		/* Also a reset if the card was on */
		card_reset();
		card.active = true;
		send_message(RDR_DATA_BLOCK, seq, icc_status(), 0, 0,
				ccid_atr, sizeof(ccid_atr), NULL, 0);
		break;
	case PC_ICC_POWER_OFF:
		card_reset();
		card.active = false;
		send_slot_status(seq);
		break;
	case PC_GET_SLOT_STATUS:
	case PC_ABORT:
		send_slot_status(seq);
		break;
	case PC_XFR_BLOCK:
		if (!card.active)
			send_failure(RDR_DATA_BLOCK, seq, icc_status(),
					ERR_ICC_MUTE);
		else if (msg[8] || msg[9])
			/* wLevelParameter: the APDU must come in one piece */
			send_failure(RDR_DATA_BLOCK, seq, icc_status(),
					ERR_BAD_LEVEL);
		else
			xfr_block(msg + CCID_HEADER, len, seq);
		break;
	case PC_GET_PARAMETERS:
	case PC_RESET_PARAMETERS:
		send_parameters(seq);
		break;
	case PC_SET_PARAMETERS:
		/* Accepted for T=1, but the parameters stay what they are */
		if (msg[7] != PROTOCOL_T1)
			send_failure(RDR_PARAMETERS, seq, icc_status(),
					ERR_BAD_PROTOCOL);
		else if (len != T1_PARAMETERS_SIZE)
			send_failure(RDR_PARAMETERS, seq, icc_status(),
					ERR_BAD_LENGTH);
		else
			send_parameters(seq);
		break;
	default:
		send_failure(answer_type(type), seq, icc_status(),
				ERR_CMD_NOT_SUPPORTED);
		break;
	}
}

/*
 * Takes one packet from the host. A message ends when the length in its
 * header is reached. A packet shorter than 64 bytes ends the transfer:
 * before that point the message is cut short; right after it, an empty
 * packet is the end mark of a message that filled its last packet.
 */
static void rx_packet(const uint8_t *packet, uint8_t n)
{
	uint8_t *msg = msg_buf + card.chain_len;
	uint32_t room = sizeof(msg_buf) - card.chain_len;
	uint32_t take = n;
	uint32_t len;

	if (rx.len == 0) {
		uint32_t data_len;

		/* Too short for a header: not a message */
		if (n < CCID_HEADER)
			return;
		data_len = packet[1] | ((uint32_t)packet[2] << 8) |
			((uint32_t)packet[3] << 16) |
			((uint32_t)packet[4] << 24);
		rx.too_long = data_len > room - CCID_HEADER;
		rx.total = rx.too_long ? 0 : CCID_HEADER + data_len;
	}

	if (rx.too_long) {
		/* Skipped up to the end of the transfer */
		if (rx.len == 0)
			memcpy(msg, packet, CCID_HEADER);
		rx.len += n;
		if (n < USB_PACKET_SIZE) {
			rx.len = 0;
			handle_message(msg, 0, true);
		}
		return;
	}

	if (take > rx.total - rx.len)
		take = rx.total - rx.len;
	memcpy(msg + rx.len, packet, take);
	rx.len += take;
	if (rx.len >= rx.total) {
		len = rx.total - CCID_HEADER;
		rx.len = 0;
		handle_message(msg, len, false);
	} else if (n < USB_PACKET_SIZE) {
		len = rx.len;
		rx.len = 0;
		handle_message(msg, 0, true);
		wipe(msg, len);
	}
}

/* Gives up a message that is half received, and overwrites that half. */
static void rx_drop(void)
{
	if (rx.len && !rx.too_long)
		wipe(msg_buf + card.chain_len, rx.len);
	rx.len = 0;
}

static void note_abort(uint8_t seq)
{
	aborting = true;
	abort_seq = seq;
}

void ccid_task(void)
{
	static const uint8_t slot_change[] = {
		RDR_NOTIFY_SLOT_CHANGE, 0x03, /* slot 0: present, changed */
	};
	uint8_t packet[USB_PACKET_SIZE];
	uint8_t slot, seq;
	int n;

	if (usb_configured() != was_configured) {
		/* The bus was reset or the device configured: start over */
		was_configured = !was_configured;
		rx_drop();
		card_reset();
		card.active = false;
		aborting = false;
		notify_pending = was_configured;
	}
	if (notify_pending && usb_ccid_notify(slot_change, sizeof(slot_change)))
		notify_pending = false;

	if (usb_ccid_take_abort(&slot, &seq) && slot == 0) {
		note_abort(seq);
		rx_drop();
	}

	while ((n = usb_ccid_read(packet)) >= 0)
		rx_packet(packet, n);
}

/* A time extension request: the host waits multiplier waiting times more */
static void wtx_message(uint8_t msg[CCID_HEADER], uint8_t multiplier)
{
	memset(msg, 0, CCID_HEADER);
	msg[0] = RDR_DATA_BLOCK;
	msg[6] = run.seq;
	msg[7] = CMD_TIME_EXTENSION | ICC_ACTIVE;
	msg[8] = multiplier;
}

void ccid_extend(uint8_t multiplier)
{
	uint8_t msg[CCID_HEADER];

	if (!run.active)
		return;
	ui_busy();
	wtx_message(msg, multiplier ? multiplier : 1);
	/* Waits for the host to fetch the packet before it, if need be */
	if (send_packet(msg, sizeof(msg)))
		run.wtx_ms = millis();
}

void ccid_keepalive(void)
{
	uint8_t msg[CCID_HEADER];
	uint8_t slot, seq;
	uint32_t now;

	ui_busy(); /* no effect while a confirmation is shown */
	if (!run.active)
		return;

	if (usb_ccid_take_abort(&slot, &seq) && slot == 0) {
		note_abort(seq);
		ui_cancel();
	}

	now = millis();
	if ((uint32_t)(now - run.wtx_ms) < CCID_WTX_MS)
		return;
	/* Skipped if the host has not fetched the previous one yet */
	wtx_message(msg, 1);
	if (usb_ccid_write(msg, sizeof(msg)))
		run.wtx_ms = now;
}
