/* Host mock of the USB packet interface (usb/usb.h). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mock.h"

#define QUEUE_DEPTH 256

struct packet {
	uint8_t len;
	uint8_t data[USB_PACKET_SIZE];
};

struct queue {
	struct packet items[QUEUE_DEPTH];
	int head, count;
};

/* to_dev: sent by the host; from_dev: sent by the device */
static struct queue fido_to_dev, fido_from_dev;
static struct queue ccid_to_dev, ccid_from_dev, ccid_notify_from_dev;
static struct queue kbd_from_dev;

static bool configured = true;
static bool tx_busy;
static int tx_budget = -1; /* writes left before busy, -1: no limit */
static uint8_t kbd_leds;
static bool abort_pending;
static uint8_t abort_slot, abort_seq;

static void push(struct queue *q, const uint8_t *data, uint8_t len)
{
	struct packet *p;

	if (q->count >= QUEUE_DEPTH || len > USB_PACKET_SIZE) {
		fprintf(stderr, "mock_usb: queue full or packet too long\n");
		abort();
	}
	p = &q->items[(q->head + q->count++) % QUEUE_DEPTH];
	memset(p->data, 0, sizeof(p->data));
	if (len)
		memcpy(p->data, data, len);
	p->len = len;
}

static int pop(struct queue *q, uint8_t *data, size_t max)
{
	struct packet *p;

	if (!q->count)
		return -1;
	p = &q->items[q->head];
	q->head = (q->head + 1) % QUEUE_DEPTH;
	q->count--;
	memcpy(data, p->data, max);
	return p->len;
}

void mock_usb_reset(void)
{
	memset(&fido_to_dev, 0, sizeof(fido_to_dev));
	memset(&fido_from_dev, 0, sizeof(fido_from_dev));
	memset(&ccid_to_dev, 0, sizeof(ccid_to_dev));
	memset(&ccid_from_dev, 0, sizeof(ccid_from_dev));
	memset(&ccid_notify_from_dev, 0, sizeof(ccid_notify_from_dev));
	memset(&kbd_from_dev, 0, sizeof(kbd_from_dev));
	configured = true;
	tx_busy = false;
	tx_budget = -1;
	kbd_leds = 0;
	abort_pending = false;
}

void mock_usb_set_configured(bool value)
{
	configured = value;
}

void mock_usb_set_tx_busy(bool busy)
{
	tx_busy = busy;
}

void mock_usb_set_tx_busy_after(int n)
{
	tx_budget = n;
	tx_busy = n == 0;
}

/* Asked before every write; counts the ones that will be taken. */
static bool can_send(void)
{
	if (!configured || tx_busy)
		return false;
	if (tx_budget > 0 && --tx_budget == 0)
		tx_busy = true;
	return true;
}

/* Device side: usb/usb.h */

void usb_init(void)
{
}

bool usb_configured(void)
{
	return configured;
}

bool usb_fido_read(uint8_t report[USB_PACKET_SIZE])
{
	return pop(&fido_to_dev, report, USB_PACKET_SIZE) >= 0;
}

bool usb_fido_write(const uint8_t report[USB_PACKET_SIZE])
{
	if (!can_send())
		return false;
	push(&fido_from_dev, report, USB_PACKET_SIZE);
	return true;
}

bool usb_fido_tx_busy(void)
{
	return tx_busy;
}

int usb_ccid_read(uint8_t packet[USB_PACKET_SIZE])
{
	return pop(&ccid_to_dev, packet, USB_PACKET_SIZE);
}

bool usb_ccid_write(const uint8_t *packet, uint8_t len)
{
	if (!can_send() || len > USB_PACKET_SIZE)
		return false;
	push(&ccid_from_dev, packet, len);
	return true;
}

bool usb_ccid_tx_busy(void)
{
	return tx_busy;
}

bool usb_ccid_notify(const uint8_t *msg, uint8_t len)
{
	if (!can_send() || len > USB_CCID_NOTIFY_SIZE)
		return false;
	push(&ccid_notify_from_dev, msg, len);
	return true;
}

bool usb_ccid_take_abort(uint8_t *slot, uint8_t *seq)
{
	if (!abort_pending)
		return false;
	abort_pending = false;
	*slot = abort_slot;
	*seq = abort_seq;
	return true;
}

bool usb_kbd_write(const uint8_t report[USB_KBD_REPORT_SIZE])
{
	if (!can_send())
		return false;
	push(&kbd_from_dev, report, USB_KBD_REPORT_SIZE);
	return true;
}

bool usb_kbd_tx_busy(void)
{
	return tx_busy;
}

uint8_t usb_kbd_leds(void)
{
	return kbd_leds;
}

/* Host side */

void mock_usb_host_fido_send(const uint8_t report[USB_PACKET_SIZE])
{
	push(&fido_to_dev, report, USB_PACKET_SIZE);
}

bool mock_usb_host_fido_recv(uint8_t report[USB_PACKET_SIZE])
{
	return pop(&fido_from_dev, report, USB_PACKET_SIZE) >= 0;
}

void mock_usb_host_ccid_send(const uint8_t *packet, uint8_t len)
{
	push(&ccid_to_dev, packet, len);
}

int mock_usb_host_ccid_recv(uint8_t packet[USB_PACKET_SIZE])
{
	return pop(&ccid_from_dev, packet, USB_PACKET_SIZE);
}

int mock_usb_host_ccid_recv_notify(uint8_t msg[USB_CCID_NOTIFY_SIZE])
{
	return pop(&ccid_notify_from_dev, msg, USB_CCID_NOTIFY_SIZE);
}

void mock_usb_host_ccid_abort(uint8_t slot, uint8_t seq)
{
	abort_pending = true;
	abort_slot = slot;
	abort_seq = seq;
}

bool mock_usb_host_kbd_recv(uint8_t report[USB_KBD_REPORT_SIZE])
{
	return pop(&kbd_from_dev, report, USB_KBD_REPORT_SIZE) >= 0;
}

void mock_usb_host_set_kbd_leds(uint8_t leds)
{
	kbd_leds = leds;
}
