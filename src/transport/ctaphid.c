/* CTAPHID transport. STUB: see ctaphid.h. */
#include "transport/ctaphid.h"
#include "usb/usb.h"

uint8_t ctaphid_capabilities;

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
	ctaphid_capabilities = 0;
	if (ctap2_handle_cbor != ctap2_default)
		ctaphid_capabilities |= CTAPHID_CAP_CBOR;
	if (u2f_handle_apdu == u2f_default)
		ctaphid_capabilities |= CTAPHID_CAP_NMSG;
}

void ctaphid_task(void)
{
	uint8_t report[USB_PACKET_SIZE];

	/* Nothing is implemented yet: drop what the host sends */
	while (usb_fido_read(report))
		;
}

void ctaphid_keepalive(uint8_t status)
{
	(void)status;
}

void ctaphid_keepalive_upneeded(void)
{
	ctaphid_keepalive(CTAPHID_STATUS_UPNEEDED);
}

void ctaphid_keepalive_processing(void)
{
	ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
}

bool ctaphid_cancelled(void)
{
	return false;
}
