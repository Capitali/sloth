#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "runner.h"
#include "sloth.h"
#include "report.h"

/* Render report_write() into a memory buffer and check the sections /
 * key facts are present. */
static char *render(const sloth_state_t *s) {
    char  *buf = NULL;
    size_t sz  = 0;
    FILE  *f   = open_memstream(&buf, &sz);
    ASSERT(f != NULL);
    report_write(s, f);
    fclose(f);
    return buf;   /* caller frees */
}

static void test_empty_report_has_sections(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    char *out = render(&s);
    ASSERT(strstr(out, "# sloth security posture report") != NULL);
    ASSERT(strstr(out, "## Alerts") != NULL);
    ASSERT(strstr(out, "Total: 0") != NULL);
    ASSERT(strstr(out, "## Asset risk") != NULL);
    ASSERT(strstr(out, "## Cleartext credential exposure") != NULL);
    ASSERT(strstr(out, "None observed.") != NULL);
    free(out);
}

static void test_report_includes_alert_attack_and_findings(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));

    /* one CRIT alert */
    s.alerts[0].type = ALERT_TYPE_CLEARTEXT_CREDS;
    s.alerts[0].sev  = ALERT_SEV_CRIT;
    snprintf(s.alerts[0].title,  sizeof(s.alerts[0].title),  "CLEARTEXT_CREDS");
    snprintf(s.alerts[0].detail, sizeof(s.alerts[0].detail), "FTP login for 'bob'");
    s.alerts[0].count = 3;
    s.alert_count = 1;

    /* one high-risk device (unrecognized AP) */
    s.devices[0].mac[0] = 0xde;
    snprintf(s.devices[0].ip, sizeof(s.devices[0].ip), "10.0.0.9");
    s.devices[0].risk = 40;
    s.devices[0].risk_flags = RISK_UNRECOGNIZED_AP | RISK_UNKNOWN_VENDOR;
    s.device_count = 1;

    /* one cleartext credential exposure */
    snprintf(s.cleartext_creds[0].proto,     sizeof(s.cleartext_creds[0].proto),     "FTP");
    snprintf(s.cleartext_creds[0].user,      sizeof(s.cleartext_creds[0].user),      "bob");
    snprintf(s.cleartext_creds[0].client_ip, sizeof(s.cleartext_creds[0].client_ip), "10.0.0.5");
    snprintf(s.cleartext_creds[0].server_ip, sizeof(s.cleartext_creds[0].server_ip), "10.0.0.9");
    s.cleartext_creds[0].server_port  = 21;
    s.cleartext_creds[0].has_password = 1;
    s.cleartext_cred_count = 1;

    char *out = render(&s);
    ASSERT(strstr(out, "CRIT: 1") != NULL);
    ASSERT(strstr(out, "T1040") != NULL);                    /* ATT&CK tag */
    ASSERT(strstr(out, "ATT&CK techniques observed") != NULL);
    ASSERT(strstr(out, "high: 1") != NULL);                  /* asset-risk rollup */
    ASSERT(strstr(out, "AU") != NULL);                       /* risk reason code */
    ASSERT(strstr(out, "bob") != NULL);                      /* cleartext user */
    ASSERT(strstr(out, "10.0.0.9:21") != NULL);
    free(out);
}

void run_report_tests(void) {
    TEST_SUITE("report");
    RUN_TEST(test_empty_report_has_sections);
    RUN_TEST(test_report_includes_alert_attack_and_findings);
}
