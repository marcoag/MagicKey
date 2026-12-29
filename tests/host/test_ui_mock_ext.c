/* The mocks of core/ui_ext.h, as the tests of the features see them. */
#include "core/ui.h"
#include "core/ui_ext.h"
#include "mock.h"
#include "mock_ui_ext.h"
#include "test.h"

TEST(code_is_recorded_and_shown_as_text)
{
	CHECK_EQ(mock_ui_code_count(), 0);
	ui_idle();
	ui_show_code("492031", 21, 30);
	CHECK_EQ(mock_ui_code_count(), 1);
	CHECK_STR(mock_ui_text(), "492031");
	CHECK_EQ(mock_ui_code_seconds_left(), 21);
	CHECK_EQ(mock_ui_code_period(), 30);
	CHECK(!ui_is_idle());
	ui_idle();
	CHECK_STR(mock_ui_text(), "");
}

TEST(code_screen_lasts_until_something_else_is_shown)
{
	CHECK(!ui_code_shown());
	ui_show_code("492031", 21, 30);
	CHECK(ui_code_shown());
	ui_show_code("492031", 20, 30);
	CHECK(ui_code_shown());
	ui_busy();
	CHECK(ui_code_shown());
	ui_show("TEXT");
	CHECK(!ui_code_shown());

	ui_show_code("12345678", 0, 0);
	CHECK(ui_code_shown());
	ui_idle();
	CHECK(!ui_code_shown());

	ui_show_code("1", 0, 0);
	CHECK(ui_code_shown());
	mock_ui_push_answer(UI_YES);
	ui_confirm("OK?", 1000, NULL);
	CHECK(!ui_code_shown());

	/* What is not a code is shown as a text, as on the badge */
	ui_show_code("123456789", 0, 0);
	CHECK(!ui_code_shown());
	ui_show_code("12AB", 0, 0);
	CHECK(!ui_code_shown());
	ui_show_code("", 0, 0);
	CHECK(!ui_code_shown());
}

TEST(code_screen_is_reset_between_tests)
{
	CHECK(!ui_code_shown());
	ui_show_code("492031", 21, 30);
	CHECK(ui_code_shown());
}

TEST(code_screen_was_reset)
{
	CHECK(!ui_code_shown());
}

TEST(busy_is_counted_and_reset_between_tests)
{
	CHECK_EQ(mock_ui_code_count(), 0);
	CHECK_EQ(mock_ui_busy_count(), 0);
	ui_idle();
	ui_busy();
	ui_busy();
	CHECK_EQ(mock_ui_busy_count(), 2);
	CHECK(ui_is_idle());
}

TEST_MAIN()
