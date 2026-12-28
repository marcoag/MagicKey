/* The UI mock itself: scripted answers, idle callback, cancel. */
#include "core/time.h"
#include "core/ui.h"
#include "test.h"

static int idle_calls;

static void idle_count(void)
{
	idle_calls++;
}

static void idle_cancel(void)
{
	idle_calls++;
	ui_cancel();
}

TEST(scripted_answers_in_order)
{
	mock_ui_push_answer(UI_YES);
	mock_ui_push_answer(UI_NO);
	mock_ui_push_answer(UI_YES);

	CHECK_EQ(ui_confirm("first?", 1000, NULL), UI_YES);
	CHECK_EQ(ui_confirm("second?", 1000, NULL), UI_NO);
	CHECK_STR(mock_ui_last_confirm(), "second?");
	CHECK_EQ(ui_confirm("third?", 1000, NULL), UI_YES);
	CHECK_EQ(mock_ui_confirm_count(), 3);
	CHECK_EQ(millis(), 0);
}

TEST(empty_queue_times_out)
{
	CHECK_EQ(ui_confirm("anyone?", 30000, NULL), UI_TIMEOUT);
	CHECK_EQ(millis(), 30000);
	mock_ui_push_answer(UI_TIMEOUT);
	CHECK_EQ(ui_confirm("anyone?", 500, NULL), UI_TIMEOUT);
	CHECK_EQ(millis(), 30500);
}

TEST(idle_callback_is_called)
{
	idle_calls = 0;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(ui_confirm("touch", 1000, idle_count), UI_YES);
	CHECK_EQ(idle_calls, 1);
}

TEST(cancel_from_idle_callback)
{
	idle_calls = 0;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(ui_confirm("touch", 1000, idle_cancel), UI_TIMEOUT);
	CHECK_EQ(idle_calls, 1);
	CHECK_EQ(millis(), 0);
	/* Cancelling outside of ui_confirm() has no effect on the next one */
	ui_cancel();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(ui_confirm("touch", 1000, NULL), UI_YES);
}

TEST(show_and_idle)
{
	CHECK(!ui_is_idle());
	ui_show("WORKING");
	CHECK_STR(mock_ui_text(), "WORKING");
	CHECK(!ui_is_idle());
	ui_idle();
	CHECK(ui_is_idle());
	CHECK_STR(mock_ui_text(), "");
	/* ui_confirm() leaves the idle screen behind */
	ui_show("BUSY");
	(void)ui_confirm("ok?", 10, NULL);
	CHECK(ui_is_idle());
}

TEST_MAIN()
