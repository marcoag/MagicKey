/*
 * What a feature does: strong definitions of hooks and applets replace
 * the defaults without any registration.
 * TEST_NO_APPS: this test brings its own definitions.
 */
#include "core/app.h"
#include "transport/ccid.h"
#include "transport/ctaphid.h"
#include "transport/kbd.h"
#include "test.h"

static int fido2_inits, fido2_ticks, oath_ticks;
static int otp_slot;
static int show_nexts;
static bool show_is_active;
static int selects, deselects;

void fido2_init(void)
{
	fido2_inits++;
}

void fido2_tick(void)
{
	fido2_ticks++;
}

void oath_tick(void)
{
	oath_ticks++;
}

void otp_button_event(uint8_t slot)
{
	otp_slot = slot;
}

bool oath_show_next(void)
{
	show_nexts++;
	return true;
}

bool oath_show_active(void)
{
	return show_is_active;
}

uint16_t ctap2_handle_cbor(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
{
	resp[0] = 0x00;
	resp[1] = req[0];
	return 2;
}

static void oath_select(void)
{
	selects++;
}

static void oath_deselect(void)
{
	deselects++;
}

static uint16_t oath_process(const apdu_t *cmd, uint8_t *resp,
		uint16_t resp_max, uint16_t *resp_len)
{
	resp[0] = cmd->ins;
	*resp_len = 1;
	return SW_OK;
}

static const uint8_t oath_aid[] = { 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01 };

const applet_t applet_oath = {
	.aid = oath_aid,
	.aid_len = sizeof(oath_aid),
	.select = oath_select,
	.deselect = oath_deselect,
	.process = oath_process,
};

TEST(init_and_tick_hooks_are_called)
{
	fido2_inits = fido2_ticks = oath_ticks = 0;
	app_init_all();
	app_tick_all();
	app_tick_all();
	CHECK_EQ(fido2_inits, 1);
	CHECK_EQ(fido2_ticks, 2);
	CHECK_EQ(oath_ticks, 2);
}

TEST(strong_hooks_replace_defaults)
{
	uint8_t req[] = { 0x04 };
	uint8_t resp[8];

	CHECK_EQ(ctap2_handle_cbor(req, 1, resp, sizeof(resp)), 2);
	CHECK_EQ(resp[1], 0x04);
	/* U2F is still the default */
	CHECK_EQ(u2f_handle_apdu(req, 1, resp, sizeof(resp)), 2);
	CHECK_EQ(resp[0], 0x6d);

	otp_slot = 0;
	otp_button_event(2);
	CHECK_EQ(otp_slot, 2);
}

TEST(codes_on_the_display_come_from_the_oath_feature)
{
	show_nexts = 0;
	show_is_active = false;
	CHECK(!app_show_active());
	show_is_active = true;
	CHECK(app_show_active());
	app_show_next();
	app_show_next();
	CHECK_EQ(show_nexts, 2);
}

TEST(capabilities_follow_the_hooks)
{
	ctaphid_init();
	CHECK_EQ(ctaphid_capabilities,
			CTAPHID_CAP_WINK | CTAPHID_CAP_CBOR | CTAPHID_CAP_NMSG);
}

TEST(linked_applet_is_found)
{
	const uint8_t longer[] = { 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01, 0x01 };
	const uint8_t shorter[] = { 0xa0, 0x00, 0x00, 0x05, 0x27 };
	const uint8_t other[] = { 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01 };
	const applet_t *a;
	apdu_t cmd = { .ins = 0xa4 };
	uint8_t resp[4];
	uint16_t resp_len = 0;

	CHECK_EQ(ccid_applet_count(), 1);
	CHECK(ccid_applet_get(0) == &applet_oath);
	CHECK(ccid_applet_get(1) == NULL);

	a = ccid_applet_find(oath_aid, sizeof(oath_aid));
	CHECK(a == &applet_oath);
	CHECK(ccid_applet_find(longer, sizeof(longer)) == &applet_oath);
	CHECK(ccid_applet_find(shorter, sizeof(shorter)) == NULL);
	CHECK(ccid_applet_find(other, sizeof(other)) == NULL);

	if (a) {
		a->select();
		CHECK_EQ(a->process(&cmd, resp, sizeof(resp), &resp_len), SW_OK);
		CHECK_EQ(resp_len, 1);
		CHECK_EQ(resp[0], 0xa4);
		a->deselect();
		CHECK_EQ(selects, 1);
		CHECK_EQ(deselects, 1);
	}
}

TEST_MAIN()
