#include <string.h>
#include "runner.h"
#include "sloth.h"
#include "views/iface.h"

static void seed(sloth_state_t *s) {
    memset(s, 0, sizeof(*s));
    snprintf(s->ifaces[0].name, sizeof(s->ifaces[0].name), "eth0");
    snprintf(s->ifaces[1].name, sizeof(s->ifaces[1].name), "lo");
    s->iface_count = 2;
    s->iface_sel   = 0;
}

static void test_toggle_hides_and_unhides(void) {
    sloth_state_t s; seed(&s);
    ASSERT_EQ(iface_is_hidden(&s, "eth0"), 0);

    view_iface_key(&s, 't');                 /* hide the selected iface */
    ASSERT_EQ(iface_is_hidden(&s, "eth0"), 1);
    ASSERT_EQ(s.iface_hidden_count, 1);
    ASSERT_EQ(iface_is_hidden(&s, "lo"), 0);  /* others unaffected */

    view_iface_key(&s, 't');                 /* toggle back */
    ASSERT_EQ(iface_is_hidden(&s, "eth0"), 0);
    ASSERT_EQ(s.iface_hidden_count, 0);
}

static void test_hidden_is_per_interface(void) {
    sloth_state_t s; seed(&s);
    s.iface_sel = 1;                          /* select "lo" */
    view_iface_key(&s, 't');
    ASSERT_EQ(iface_is_hidden(&s, "lo"),   1);
    ASSERT_EQ(iface_is_hidden(&s, "eth0"), 0);
    ASSERT_EQ(iface_is_hidden(&s, "wlan0"), 0);  /* unknown name */
}

void run_iface_hidden_tests(void) {
    TEST_SUITE("iface election (hide)");
    RUN_TEST(test_toggle_hides_and_unhides);
    RUN_TEST(test_hidden_is_per_interface);
}
