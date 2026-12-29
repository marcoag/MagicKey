/*
 * USB device on the CH582: hardware setup, interrupt, control endpoint
 * state machine and the data endpoints with their queues.
 *
 * The interrupt only moves packets between the endpoint buffers and the
 * queues; everything else happens in the main loop through usb.h.
 */
#include <string.h>

#include "CH58x_common.h"

#include "core/rng.h"
#include "usb/desc.h"
#include "usb/usb.h"
#include "usb/usb_priv.h"

#define EP_COUNT 8
#define RXQ_DEPTH 4

/*
 * Endpoint buffers. EP0 has one 64-byte buffer for both directions. The
 * other endpoints are enabled in both directions, which gives them a
 * receive buffer followed by a transmit buffer.
 */
static __attribute__((aligned(4))) uint8_t ep0_buf[USB_PACKET_SIZE];
static __attribute__((aligned(4))) uint8_t ep_fido_buf[2 * USB_PACKET_SIZE];
static __attribute__((aligned(4))) uint8_t ep_ccid_buf[2 * USB_PACKET_SIZE];
static __attribute__((aligned(4))) uint8_t ep_kbd_buf[2 * USB_PACKET_SIZE];
static __attribute__((aligned(4))) uint8_t ep_ccid_int_buf[2 * USB_PACKET_SIZE];

static volatile uint8_t *const ep_ctrl[EP_COUNT] = {
	&R8_UEP0_CTRL, &R8_UEP1_CTRL, &R8_UEP2_CTRL, &R8_UEP3_CTRL,
	&R8_UEP4_CTRL, &R8_UEP5_CTRL, &R8_UEP6_CTRL, &R8_UEP7_CTRL,
};

static volatile uint8_t *const ep_tlen[EP_COUNT] = {
	&R8_UEP0_T_LEN, &R8_UEP1_T_LEN, &R8_UEP2_T_LEN, &R8_UEP3_T_LEN,
	&R8_UEP4_T_LEN, &R8_UEP5_T_LEN, &R8_UEP6_T_LEN, &R8_UEP7_T_LEN,
};

/* Which directions of the data endpoints are in use */
#define EP_HAS_OUT(ep) ((ep) == USB_EP_FIDO || (ep) == USB_EP_CCID)
#define EP_HAS_IN(ep) ((ep) == USB_EP_FIDO || (ep) == USB_EP_CCID || \
		(ep) == USB_EP_KBD || (ep) == USB_EP_CCID_INT)

struct rxq {
	uint8_t head;
	uint8_t count;
	uint8_t len[RXQ_DEPTH];
	uint8_t data[RXQ_DEPTH][USB_PACKET_SIZE];
};

static struct rxq fido_rxq, ccid_rxq;

static volatile uint8_t started;
static volatile uint8_t configuration;
static volatile uint8_t tx_busy[EP_COUNT];
static uint8_t halted_in[EP_COUNT], halted_out[EP_COUNT];

/* Control transfer in progress */
static struct usb_setup setup;
static const uint8_t *ctl_data;
static uint16_t ctl_left;
static bool ctl_in; /* IN data stage running */
static bool ctl_zlp; /* IN data stage ends with an empty packet */
static bool ctl_out; /* OUT data stage expected */
static int16_t pending_addr = -1;

static void irq_off(void)
{
	if (started)
		PFIC_DisableIRQ(USB_IRQn);
}

static void irq_on(void)
{
	if (started)
		PFIC_EnableIRQ(USB_IRQn);
}

static void ep_set_rx_res(uint8_t ep, uint8_t res)
{
	*ep_ctrl[ep] = (*ep_ctrl[ep] & ~MASK_UEP_R_RES) | res;
}

static void ep_set_tx_res(uint8_t ep, uint8_t res)
{
	*ep_ctrl[ep] = (*ep_ctrl[ep] & ~MASK_UEP_T_RES) | res;
}

/* Puts the data endpoints into their initial state: toggles DATA0, queues
 * empty, nothing to send, not halted. */
static void data_eps_reset(void)
{
	fido_rxq.head = fido_rxq.count = 0;
	ccid_rxq.head = ccid_rxq.count = 0;
	for (uint8_t ep = 1; ep < EP_COUNT; ep++) {
		tx_busy[ep] = 0;
		halted_in[ep] = halted_out[ep] = 0;
		*ep_tlen[ep] = 0;
		*ep_ctrl[ep] = UEP_T_RES_NAK |
			(EP_HAS_OUT(ep) ? UEP_R_RES_ACK : UEP_R_RES_NAK);
	}
}

static void bus_reset(void)
{
	R8_USB_DEV_AD = 0;
	R8_UEP0_T_LEN = 0;
	R8_UEP0_CTRL = UEP_R_RES_ACK | UEP_T_RES_NAK;
	configuration = 0;
	pending_addr = -1;
	ctl_in = ctl_zlp = ctl_out = false;
	ctl_left = 0;
	data_eps_reset();
	usb_ctrl_reset();
}

/* Services for ctrl.c */

void usb_dev_set_address(uint8_t addr)
{
	pending_addr = addr;
}

void usb_dev_set_configuration(uint8_t value)
{
	data_eps_reset();
	configuration = value;
}

uint8_t usb_dev_configuration(void)
{
	return configuration;
}

static bool ep_addr_valid(uint8_t ep_addr)
{
	uint8_t ep = ep_addr & 0x7f;

	if (ep == 0 || ep >= EP_COUNT)
		return false;
	return (ep_addr & 0x80) ? EP_HAS_IN(ep) : EP_HAS_OUT(ep);
}

int usb_dev_ep_halted(uint8_t ep_addr)
{
	uint8_t ep = ep_addr & 0x7f;

	if (ep_addr_valid(ep_addr))
		return (ep_addr & 0x80) ? halted_in[ep] : halted_out[ep];
	if (ep == 0)
		return 0;
	return -1;
}

int usb_dev_ep_set_halt(uint8_t ep_addr, bool halt)
{
	uint8_t ep = ep_addr & 0x7f;
	struct rxq *q = ep == USB_EP_FIDO ? &fido_rxq : &ccid_rxq;

	if (!ep_addr_valid(ep_addr))
		return -1;
	if (ep_addr & 0x80) {
		halted_in[ep] = halt;
		tx_busy[ep] = 0;
		*ep_ctrl[ep] &= ~RB_UEP_T_TOG;
		ep_set_tx_res(ep, halt ? UEP_T_RES_STALL : UEP_T_RES_NAK);
	} else {
		halted_out[ep] = halt;
		*ep_ctrl[ep] &= ~RB_UEP_R_TOG;
		if (halt)
			ep_set_rx_res(ep, UEP_R_RES_STALL);
		else
			ep_set_rx_res(ep, q->count < RXQ_DEPTH ?
					UEP_R_RES_ACK : UEP_R_RES_NAK);
	}
	return 0;
}

/* Control endpoint */

/* Loads the next packet of the IN data stage. */
static void ep0_load(void)
{
	uint8_t n = ctl_left > USB_PACKET_SIZE ? USB_PACKET_SIZE : ctl_left;

	memcpy(ep0_buf, ctl_data, n);
	ctl_data += n;
	ctl_left -= n;
	if (n < USB_PACKET_SIZE)
		ctl_zlp = false;
	R8_UEP0_T_LEN = n;
}

static void ep0_setup(void)
{
	const uint8_t *data = NULL;
	uint16_t len = 0;

	R8_UEP0_CTRL = RB_UEP_R_TOG | RB_UEP_T_TOG |
		UEP_R_RES_ACK | UEP_T_RES_NAK;

	setup.bmRequestType = ep0_buf[0];
	setup.bRequest = ep0_buf[1];
	setup.wValue = ep0_buf[2] | (ep0_buf[3] << 8);
	setup.wIndex = ep0_buf[4] | (ep0_buf[5] << 8);
	setup.wLength = ep0_buf[6] | (ep0_buf[7] << 8);

	ctl_in = ctl_zlp = ctl_out = false;
	ctl_left = 0;
	pending_addr = -1;

	if (!usb_ctrl_setup(&setup, &data, &len)) {
		R8_UEP0_CTRL = RB_UEP_R_TOG | RB_UEP_T_TOG |
			UEP_R_RES_STALL | UEP_T_RES_STALL;
		return;
	}

	if (setup.bmRequestType & USB_REQ_DIR_IN) {
		if (len > setup.wLength)
			len = setup.wLength;
		/* A short answer that ends on a packet boundary needs an
		 * empty packet to tell the host that it is complete. */
		ctl_zlp = len && len < setup.wLength &&
			(len % USB_PACKET_SIZE) == 0;
		ctl_data = data;
		ctl_left = len;
		ctl_in = true;
		ep0_load();
	} else {
		/* Status stage, after the data stage if there is one */
		ctl_out = setup.wLength != 0;
		R8_UEP0_T_LEN = 0;
	}
	R8_UEP0_CTRL = RB_UEP_R_TOG | RB_UEP_T_TOG |
		UEP_R_RES_ACK | UEP_T_RES_ACK;
}

static void ep0_in(void)
{
	if (ctl_in && (ctl_left || ctl_zlp)) {
		ep0_load();
		R8_UEP0_CTRL ^= RB_UEP_T_TOG;
		return;
	}
	if (!ctl_in && pending_addr >= 0) {
		/* Status stage of SET_ADDRESS is done */
		R8_USB_DEV_AD = (R8_USB_DEV_AD & RB_UDA_GP_BIT) | pending_addr;
		pending_addr = -1;
	}
	ctl_in = false;
	R8_UEP0_T_LEN = 0;
	R8_UEP0_CTRL = (R8_UEP0_CTRL & RB_UEP_R_TOG) |
		UEP_R_RES_ACK | UEP_T_RES_NAK;
}

static void ep0_out(uint8_t status)
{
	if (ctl_out && (status & RB_UIS_TOG_OK)) {
		ctl_out = false;
		usb_ctrl_out(&setup, ep0_buf, R8_USB_RX_LEN);
	}
}

/* Data endpoints, interrupt side */

static void rx_packet(uint8_t ep, struct rxq *q, const uint8_t *buf,
		bool fixed_size)
{
	uint8_t len = R8_USB_RX_LEN;
	uint8_t slot;

	if (len > USB_PACKET_SIZE)
		len = USB_PACKET_SIZE;
	if (fixed_size && len == 0)
		return;
	/* Cannot be full: the endpoint answers NAK while it is */
	if (q->count >= RXQ_DEPTH)
		return;
	slot = (q->head + q->count) % RXQ_DEPTH;
	memcpy(q->data[slot], buf, len);
	memset(q->data[slot] + len, 0, USB_PACKET_SIZE - len);
	q->len[slot] = len;
	q->count++;
	if (q->count >= RXQ_DEPTH)
		ep_set_rx_res(ep, UEP_R_RES_NAK);
	/*
	 * For the random number generator: where in the display tick (a
	 * count at 60 MHz) the packet arrived. The host sends by its own
	 * clock.
	 */
	rng_event(R32_TMR0_COUNT);
}

static void transfer(uint8_t status)
{
	uint8_t ep = status & MASK_UIS_ENDP;

	switch (status & MASK_UIS_TOKEN) {
	case UIS_TOKEN_IN:
		if (ep == 0) {
			ep0_in();
		} else if (ep < EP_COUNT && EP_HAS_IN(ep)) {
			/* The packet has been fetched by the host */
			*ep_ctrl[ep] ^= RB_UEP_T_TOG;
			ep_set_tx_res(ep, halted_in[ep] ?
					UEP_T_RES_STALL : UEP_T_RES_NAK);
			tx_busy[ep] = 0;
		}
		break;
	case UIS_TOKEN_OUT:
		if (ep == 0) {
			ep0_out(status);
			break;
		}
		/* A packet with the wrong toggle is a repetition */
		if (!(status & RB_UIS_TOG_OK))
			break;
		if (ep == USB_EP_FIDO) {
			*ep_ctrl[ep] ^= RB_UEP_R_TOG;
			rx_packet(ep, &fido_rxq, ep_fido_buf, true);
		} else if (ep == USB_EP_CCID) {
			*ep_ctrl[ep] ^= RB_UEP_R_TOG;
			rx_packet(ep, &ccid_rxq, ep_ccid_buf, false);
		}
		break;
	default:
		break;
	}
}

/* Kept out of the interrupt entry below, which is copied to RAM. */
static __attribute__((noinline)) void usb_irq(void)
{
	uint8_t flags = R8_USB_INT_FG;

	if (flags & RB_UIF_TRANSFER) {
		uint8_t status = R8_USB_INT_ST;

		/* Token value 0x30 stands for SETUP or for no token. SETUP
		 * packets are handled through RB_UIS_SETUP_ACT below, the
		 * way the WCH examples do it. */
		if ((status & MASK_UIS_TOKEN) != UIS_TOKEN_SETUP) {
			transfer(status);
			R8_USB_INT_FG = RB_UIF_TRANSFER;
		}
		if (R8_USB_INT_ST & RB_UIS_SETUP_ACT) {
			ep0_setup();
			R8_USB_INT_FG = RB_UIF_TRANSFER;
		}
	} else if (flags & RB_UIF_BUS_RST) {
		bus_reset();
		R8_USB_INT_FG = RB_UIF_BUS_RST;
	} else if (flags & RB_UIF_SUSPEND) {
		/* Suspend and resume need no action */
		R8_USB_INT_FG = RB_UIF_SUSPEND;
	} else {
		R8_USB_INT_FG = flags;
	}
}

__INTERRUPT
__HIGH_CODE
void USB_IRQHandler(void)
{
	usb_irq();
}

/* Main loop side */

void usb_init(void)
{
	R8_USB_CTRL = 0x00;

	R8_UEP4_1_MOD = RB_UEP1_RX_EN | RB_UEP1_TX_EN;
	R8_UEP2_3_MOD = RB_UEP2_RX_EN | RB_UEP2_TX_EN |
		RB_UEP3_RX_EN | RB_UEP3_TX_EN;
	R8_UEP567_MOD = RB_UEP5_RX_EN | RB_UEP5_TX_EN;

	R16_UEP0_DMA = (uint16_t)(uint32_t)ep0_buf;
	R16_UEP1_DMA = (uint16_t)(uint32_t)ep_fido_buf;
	R16_UEP2_DMA = (uint16_t)(uint32_t)ep_ccid_buf;
	R16_UEP3_DMA = (uint16_t)(uint32_t)ep_kbd_buf;
	R16_UEP5_DMA = (uint16_t)(uint32_t)ep_ccid_int_buf;

	bus_reset();

	R8_USB_CTRL = RB_UC_DEV_PU_EN | RB_UC_INT_BUSY | RB_UC_DMA_EN;
	R16_PIN_ANALOG_IE |= RB_PIN_USB_IE | RB_PIN_USB_DP_PU;
	R8_USB_INT_FG = 0xFF;
	R8_UDEV_CTRL = RB_UD_PD_DIS | RB_UD_PORT_EN;
	R8_USB_INT_EN = RB_UIE_SUSPEND | RB_UIE_BUS_RST | RB_UIE_TRANSFER;

	started = 1;
	PFIC_EnableIRQ(USB_IRQn);
}

bool usb_configured(void)
{
	return configuration != 0;
}

static int rx_take(uint8_t ep, struct rxq *q, uint8_t *packet)
{
	int len = -1;

	irq_off();
	if (q->count) {
		len = q->len[q->head];
		memcpy(packet, q->data[q->head], USB_PACKET_SIZE);
		q->head = (q->head + 1) % RXQ_DEPTH;
		q->count--;
		if (!halted_out[ep])
			ep_set_rx_res(ep, UEP_R_RES_ACK);
	}
	irq_on();
	return len;
}

static bool tx_put(uint8_t ep, uint8_t *ep_buf, const uint8_t *data,
		uint8_t len)
{
	bool ok = false;

	if (len > USB_PACKET_SIZE)
		return false;
	irq_off();
	if (configuration && !tx_busy[ep] && !halted_in[ep]) {
		memcpy(ep_buf + USB_PACKET_SIZE, data, len);
		*ep_tlen[ep] = len;
		tx_busy[ep] = 1;
		ep_set_tx_res(ep, UEP_T_RES_ACK);
		ok = true;
	}
	irq_on();
	return ok;
}

bool usb_fido_read(uint8_t report[USB_PACKET_SIZE])
{
	return rx_take(USB_EP_FIDO, &fido_rxq, report) >= 0;
}

bool usb_fido_write(const uint8_t report[USB_PACKET_SIZE])
{
	return tx_put(USB_EP_FIDO, ep_fido_buf, report, USB_PACKET_SIZE);
}

bool usb_fido_tx_busy(void)
{
	return tx_busy[USB_EP_FIDO];
}

int usb_ccid_read(uint8_t packet[USB_PACKET_SIZE])
{
	return rx_take(USB_EP_CCID, &ccid_rxq, packet);
}

bool usb_ccid_write(const uint8_t *packet, uint8_t len)
{
	return tx_put(USB_EP_CCID, ep_ccid_buf, packet, len);
}

bool usb_ccid_tx_busy(void)
{
	return tx_busy[USB_EP_CCID];
}

bool usb_ccid_notify(const uint8_t *msg, uint8_t len)
{
	if (len > USB_CCID_NOTIFY_SIZE)
		return false;
	return tx_put(USB_EP_CCID_INT, ep_ccid_int_buf, msg, len);
}

bool usb_kbd_write(const uint8_t report[USB_KBD_REPORT_SIZE])
{
	return tx_put(USB_EP_KBD, ep_kbd_buf, report, USB_KBD_REPORT_SIZE);
}

bool usb_kbd_tx_busy(void)
{
	return tx_busy[USB_EP_KBD];
}
