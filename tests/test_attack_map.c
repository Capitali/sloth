#include <string.h>
#include "runner.h"
#include "sloth.h"
#include "attack_map.h"

/* Every alert type must map to a real technique id (starts with 'T'), so
 * the report and JSONL never emit a blank tag as new alerts are added. */
static void test_every_alert_has_a_technique(void) {
    for (int t = 0; t < ALERT_TYPE_COUNT; t++) {
        const char *id = attack_technique_id((alert_type_t)t);
        ASSERT(id != NULL);
        ASSERT(id[0] == 'T');                 /* not the "-" fallback */
        ASSERT(attack_technique_name((alert_type_t)t)[0] != '\0');
    }
}

static void test_spot_check_mappings(void) {
    ASSERT_STR(attack_technique_id(ALERT_TYPE_SSH_BRUTE_FORCE),  "T1110");
    ASSERT_STR(attack_technique_id(ALERT_TYPE_ARP_SPOOF),        "T1557.002");
    ASSERT_STR(attack_technique_id(ALERT_TYPE_CLEARTEXT_CREDS),  "T1040");
    ASSERT_STR(attack_technique_id(ALERT_TYPE_PORT_SCAN),        "T1046");
    ASSERT_STR(attack_technique_name(ALERT_TYPE_CLEARTEXT_CREDS), "Network Sniffing");
}

static void test_out_of_range_is_safe(void) {
    ASSERT_STR(attack_technique_id((alert_type_t)ALERT_TYPE_COUNT), "-");
    ASSERT_STR(attack_technique_id((alert_type_t)-1), "-");
    ASSERT_STR(attack_technique_name((alert_type_t)999), "");
}

void run_attack_map_tests(void) {
    TEST_SUITE("attack_map");
    RUN_TEST(test_every_alert_has_a_technique);
    RUN_TEST(test_spot_check_mappings);
    RUN_TEST(test_out_of_range_is_safe);
}
