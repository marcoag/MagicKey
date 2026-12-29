/*
 * CTAPHID transport: framing, channels and dispatch to the U2F and CTAP2
 * hooks, see ctaphid.h. Follows the USB HID chapter of the FIDO CTAP
 * specification.
 */
#include <string.h>

#include "core/time.h"
#include "core/ui.h"
#include "core/ui_ext.h"
#include "core/wipe.h"
#include "transport/ctaphid.h"
#include "usb/usb.h"

#define CID_BROADCAST 0xffffffffu
#define CID_LAST 0xfffffffeu

#define TYPE_INIT 0x80 /* bit 7 of byte 4: initialization packet */
#define INIT_HEADER 7 /* channel, command, length */
#define CONT_HEADER 5 /* channel, sequence number */
#define INIT_DATA (USB_PACKET_SIZE - INIT_HEADER)
#define CONT_DATA (USB_PACKET_SIZE - CONT_HEADER)

#define INIT_NONCE_SIZE 8
#define INIT_RESPONSE_SIZE 17

#define WINK_TEXT "WINK"

uint8_t ctaphid_capabilities;

static uint8_t req_buf[CTAPHID_MAX_MESSAGE];
static uint8_t resp_buf[CTAPHID_MAX_MESSAGE];

/* The request that is being received */
static struct {
	bool active;
	uint32_t cid;
	uint8_t cmd;
	uint8_t seq; /* number of the next continuation packet */
	uint16_t len, got;
	uint32_t last_ms; /* when its last packet came */
} rx;

/* The request that a hook is working on */
static struct {
	bool active;
	uint32_t cid;
	bool resync; /* INIT came on its channel: answer that instead */
	uint8_t nonce[INIT_NONCE_SIZE];
	bool ka_sent;
	uint8_t ka_status;
	uint32_t ka_ms;
} run;

/* Channels 1 to last_cid are allocated */
static uint32_t last_cid;
static bool cancelled;
static bool winking;
static uint32_t wink_ms;

/*
 * The default hooks. The public names are weak aliases, which lets
 * ctaphid_init() see whether a feature has replaced them.
 */
static uint16_t u2f_default(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
{
	(void)req;
	(void)req_len;
	if (resp_max < 2)
		return 0;
	resp[0] = U2F_SW_INS_NOT_SUPPORTED >> 8;
	resp[1] = U2F_SW_INS_NOT_SUPPORTED & 0xff;
	return 2;
}

static uint16_t ctap2_default(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
{
	(void)req;
	(void)req_len;
	if (resp_max < 1)
		return 0;
	resp[0] = CTAP1_ERR_INVALID_COMMAND;
	return 1;
}

uint16_t u2f_handle_apdu(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
	__attribute__((weak, alias("u2f_default")));

uint16_t ctap2_handle_cbor(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
	__attribute__((weak, alias("ctap2_default")));

void ctaphid_init(void)
{
	ctaphid_capabilities = CTAPHID_CAP_WINK;
	if (ctap2_handle_cbor != ctap2_default)
		ctaphid_capabilities |= CTAPHID_CAP_CBOR;
	if (u2f_handle_apdu == u2f_default)
		ctaphid_capabilities |= CTAPHID_CAP_NMSG;

	memset(&rx, 0, sizeof(rx));
	memset(&run, 0, sizeof(run));
	last_cid = 0;
	cancelled = false;
	winking = false;
}

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		((uint32_t)p[2] << 8) | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

/* Waits for the host to fetch the previous report if necessary. */
static bool send_report(const uint8_t report[USB_PACKET_SIZE])
{
	uint32_t start = millis();

	while (!usb_fido_write(report)) {
		if (!usb_configured())
			return false;
		if ((uint32_t)(millis() - start) >= CTAPHID_SEND_TIMEOUT_MS)
			return false;
		delay_ms(1);
	}
	return true;
}

static void send_message(uint32_t cid, uint8_t cmd, const uint8_t *data,
		uint16_t len)
{
	uint8_t report[USB_PACKET_SIZE] = { 0 };
	uint16_t off = len < INIT_DATA ? len : INIT_DATA;
	uint8_t seq = 0;

	put_be32(report, cid);
	report[4] = cmd;
	report[5] = len >> 8;
	report[6] = len & 0xff;
	if (off)
		memcpy(report + INIT_HEADER, data, off);
	if (!send_report(report))
		return;

	while (off < len) {
		uint16_t n = len - off < CONT_DATA ? len - off : CONT_DATA;

		memset(report + CONT_HEADER, 0, CONT_DATA);
		report[4] = seq++;
		memcpy(report + CONT_HEADER, data + off, n);
		if (!send_report(report))
			return;
		off += n;
	}
}

static void send_error(uint32_t cid, uint8_t code)
{
	send_message(cid, CTAPHID_ERROR, &code, 1);
}

static bool cid_allocated(uint32_t cid)
{
	return cid != 0 && cid <= last_cid;
}

/*
 * Answers an INIT. On the broadcast channel a new channel is allocated;
 * on an allocated channel the answer repeats that channel.
 */
static void send_init_response(uint32_t cid, const uint8_t *nonce)
{
	uint8_t data[INIT_RESPONSE_SIZE];
	uint32_t new_cid = cid;

	if (cid == CID_BROADCAST) {
		if (last_cid < CID_LAST)
			last_cid++;
		new_cid = last_cid;
	}
	memcpy(data, nonce, INIT_NONCE_SIZE);
	put_be32(data + 8, new_cid);
	data[12] = CTAPHID_PROTOCOL_VERSION;
	data[13] = CTAPHID_DEVICE_VERSION_MAJOR;
	data[14] = CTAPHID_DEVICE_VERSION_MINOR;
	data[15] = CTAPHID_DEVICE_VERSION_BUILD;
	data[16] = ctaphid_capabilities;
	send_message(cid, CTAPHID_INIT, data, sizeof(data));
}

static void cancel_running(void)
{
	cancelled = true;
	ui_cancel();
}

static bool cmd_known(uint8_t cmd)
{
	switch (cmd) {
	case CTAPHID_PING:
	case CTAPHID_MSG:
	case CTAPHID_WINK:
	case CTAPHID_CBOR:
		return true;
	default:
		return false;
	}
}

static void wink(void)
{
	/* Only over the idle screen, not over what a feature shows */
	if (!ui_is_idle() && !winking)
		return;
	ui_show(WINK_TEXT);
	winking = true;
	wink_ms = millis();
}

/* Handles the request in req_buf and sends the answer. */
static void execute(void)
{
	uint32_t cid = rx.cid;
	uint8_t cmd = rx.cmd;
	uint16_t len = rx.len;
	uint16_t n;

	rx.active = false;

	switch (cmd) {
	case CTAPHID_PING:
		send_message(cid, cmd, req_buf, len);
		return;
	case CTAPHID_WINK:
		wink();
		send_message(cid, cmd, NULL, 0);
		return;
	case CTAPHID_MSG:
		if (ctaphid_capabilities & CTAPHID_CAP_NMSG) {
			send_error(cid, CTAP1_ERR_INVALID_COMMAND);
			return;
		}
		break;
	case CTAPHID_CBOR:
		if (!(ctaphid_capabilities & CTAPHID_CAP_CBOR)) {
			send_error(cid, CTAP1_ERR_INVALID_COMMAND);
			return;
		}
		if (len == 0) {
			send_error(cid, CTAP1_ERR_INVALID_LENGTH);
			return;
		}
		break;
	default:
		send_error(cid, CTAP1_ERR_INVALID_COMMAND);
		return;
	}

	memset(&run, 0, sizeof(run));
	run.active = true;
	run.cid = cid;
	cancelled = false;

	if (cmd == CTAPHID_MSG)
		n = u2f_handle_apdu(req_buf, len, resp_buf, sizeof(resp_buf));
	else
		n = ctap2_handle_cbor(req_buf, len, resp_buf, sizeof(resp_buf));

	run.active = false;
	/* The request has been dealt with; it may have held secrets */
	wipe(req_buf, len);

	if (run.resync)
		send_init_response(cid, run.nonce);
	else if (n == 0 || n > sizeof(resp_buf))
		send_error(cid, CTAP1_ERR_OTHER);
	else
		send_message(cid, cmd, resp_buf, n);
}

static void handle_init_packet(const uint8_t *report)
{
	uint32_t cid = get_be32(report);
	uint8_t cmd = report[4];
	uint16_t len = (report[5] << 8) | report[6];

	if (cmd == CTAPHID_INIT) {
		if (cid != CID_BROADCAST && !cid_allocated(cid)) {
			send_error(cid, CTAP1_ERR_INVALID_CHANNEL);
			return;
		}
		if (len != INIT_NONCE_SIZE) {
			send_error(cid, CTAP1_ERR_INVALID_LENGTH);
			return;
		}
		/* On its own channel INIT gives up the request in progress */
		if (rx.active && rx.cid == cid)
			rx.active = false;
		if (run.active && run.cid == cid) {
			/* Answered once the hook has returned */
			run.resync = true;
			memcpy(run.nonce, report + INIT_HEADER,
					INIT_NONCE_SIZE);
			cancel_running();
			return;
		}
		send_init_response(cid, report + INIT_HEADER);
		return;
	}

	if (!cid_allocated(cid)) {
		send_error(cid, CTAP1_ERR_INVALID_CHANNEL);
		return;
	}

	if (run.active) {
		if (cid == run.cid && cmd == CTAPHID_CANCEL)
			cancel_running();
		else
			send_error(cid, CTAP1_ERR_CHANNEL_BUSY);
		return;
	}

	if (rx.active) {
		if (cid == rx.cid) {
			/* A new request instead of the next continuation */
			rx.active = false;
			send_error(cid, CTAP1_ERR_INVALID_SEQ);
		} else {
			send_error(cid, CTAP1_ERR_CHANNEL_BUSY);
		}
		return;
	}

	/* Nothing to cancel: no answer */
	if (cmd == CTAPHID_CANCEL)
		return;
	if (!cmd_known(cmd)) {
		send_error(cid, CTAP1_ERR_INVALID_COMMAND);
		return;
	}
	if (len > CTAPHID_MAX_MESSAGE) {
		send_error(cid, CTAP1_ERR_INVALID_LENGTH);
		return;
	}

	rx.active = true;
	rx.cid = cid;
	rx.cmd = cmd;
	rx.seq = 0;
	rx.len = len;
	rx.got = len < INIT_DATA ? len : INIT_DATA;
	rx.last_ms = millis();
	memcpy(req_buf, report + INIT_HEADER, rx.got);
	if (rx.got >= rx.len)
		execute();
}

static void handle_cont_packet(const uint8_t *report)
{
	uint16_t n;

	/* Not part of the request being received: ignored */
	if (!rx.active || get_be32(report) != rx.cid)
		return;
	if (report[4] != rx.seq) {
		rx.active = false;
		send_error(rx.cid, CTAP1_ERR_INVALID_SEQ);
		return;
	}
	rx.seq++;
	n = rx.len - rx.got < CONT_DATA ? rx.len - rx.got : CONT_DATA;
	memcpy(req_buf + rx.got, report + CONT_HEADER, n);
	rx.got += n;
	rx.last_ms = millis();
	if (rx.got >= rx.len)
		execute();
}

static void handle_report(const uint8_t *report)
{
	if (report[4] & TYPE_INIT)
		handle_init_packet(report);
	else
		handle_cont_packet(report);
}

void ctaphid_task(void)
{
	uint8_t report[USB_PACKET_SIZE];

	while (usb_fido_read(report))
		handle_report(report);

	if (rx.active && (uint32_t)(millis() - rx.last_ms) >=
			CTAPHID_TRANSACTION_TIMEOUT_MS) {
		rx.active = false;
		send_error(rx.cid, CTAP1_ERR_TIMEOUT);
	}

	if (winking && (uint32_t)(millis() - wink_ms) >= CTAPHID_WINK_MS) {
		winking = false;
		ui_idle();
	}
}

void ctaphid_keepalive(uint8_t status)
{
	uint8_t report[USB_PACKET_SIZE];
	uint32_t now;

	if (!run.active)
		return;

	/* CANCEL, INIT, and requests on other channels (busy) */
	while (usb_fido_read(report))
		handle_report(report);

	now = millis();
	if (run.ka_sent && run.ka_status == status &&
			(uint32_t)(now - run.ka_ms) < CTAPHID_KEEPALIVE_MS)
		return;

	memset(report, 0, sizeof(report));
	put_be32(report, run.cid);
	report[4] = CTAPHID_KEEPALIVE;
	report[6] = 1;
	report[7] = status;
	/* Skipped if the host has not fetched the previous report yet */
	if (usb_fido_write(report)) {
		run.ka_sent = true;
		run.ka_status = status;
		run.ka_ms = now;
	}
}

void ctaphid_keepalive_upneeded(void)
{
	ctaphid_keepalive(CTAPHID_STATUS_UPNEEDED);
}

void ctaphid_keepalive_processing(void)
{
	ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
	ui_busy();
}

bool ctaphid_cancelled(void)
{
	return cancelled;
}
