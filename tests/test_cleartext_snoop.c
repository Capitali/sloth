#include <string.h>
#include <stdint.h>
#include "runner.h"
#include "sloth.h"
#include "cleartext_snoop.h"

static int obs(const char *cl, uint16_t sp, const char *sv, uint16_t dp,
               const char *ascii) {
    return cleartext_observe(cl, sp, sv, dp,
                             (const uint8_t *)ascii, (int)strlen(ascii));
}

static const cleartext_cred_t *find(const sloth_state_t *s,
                                    const char *proto, const char *user) {
    for (int i = 0; i < s->cleartext_cred_count; i++) {
        const cleartext_cred_t *e = &s->cleartext_creds[i];
        if (strcmp(e->proto, proto) == 0 && strcmp(e->user, user) == 0)
            return e;
    }
    return NULL;
}

/* ── HTTP Basic ──────────────────────────────────────────── */
/* base64("user:pass") == "dXNlcjpwYXNz" */
static void test_http_basic(void) {
    cleartext_snoop_clear();
    ASSERT(obs("10.0.0.5", 40000, "93.184.216.34", 80,
               "GET /admin HTTP/1.1\r\n"
               "Authorization: Basic dXNlcjpwYXNz\r\n\r\n"));
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    const cleartext_cred_t *e = find(&s, "HTTP", "user");
    ASSERT(e != NULL);
    ASSERT_EQ((int)e->server_port, 80);
    ASSERT_EQ(e->has_password, 1);
    ASSERT_STR(e->server_ip, "93.184.216.34");
}

static void test_http_no_auth_header_ignored(void) {
    cleartext_snoop_clear();
    ASSERT_EQ(obs("10.0.0.5", 40000, "1.2.3.4", 80,
                  "GET / HTTP/1.1\r\nHost: x\r\n\r\n"), 0);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    ASSERT_EQ(s.cleartext_cred_count, 0);
}

/* ── FTP: USER then PASS across two segments ─────────────── */
static void test_ftp_user_then_pass(void) {
    cleartext_snoop_clear();
    ASSERT(obs("10.0.0.5", 40001, "10.0.0.9", 21, "USER alice\r\n"));
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    const cleartext_cred_t *e = find(&s, "FTP", "alice");
    ASSERT(e != NULL);
    ASSERT_EQ(e->has_password, 0);      /* no PASS yet */

    ASSERT(obs("10.0.0.5", 40001, "10.0.0.9", 21, "PASS hunter2\r\n"));
    memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    e = find(&s, "FTP", "alice");
    ASSERT(e != NULL);
    ASSERT_EQ(e->has_password, 1);      /* PASS marked it */
}

/* ── POP3 ────────────────────────────────────────────────── */
static void test_pop3_user(void) {
    cleartext_snoop_clear();
    ASSERT(obs("10.0.0.5", 40002, "10.0.0.9", 110, "USER mailguy\r\n"));
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    ASSERT(find(&s, "POP3", "mailguy") != NULL);
}

/* ── IMAP LOGIN (user + pass on one line) ────────────────── */
static void test_imap_login(void) {
    cleartext_snoop_clear();
    ASSERT(obs("10.0.0.5", 40003, "10.0.0.9", 143, "a1 LOGIN bob s3cret\r\n"));
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    const cleartext_cred_t *e = find(&s, "IMAP", "bob");
    ASSERT(e != NULL);
    ASSERT_EQ(e->has_password, 1);
}

/* ── SMTP AUTH PLAIN ─────────────────────────────────────── */
/* base64("\0dave\0x") == "AGRhdmUAeA==" (authzid empty, authcid "dave") */
static void test_smtp_auth_plain(void) {
    cleartext_snoop_clear();
    ASSERT(obs("10.0.0.5", 40004, "10.0.0.9", 587, "AUTH PLAIN AGRhdmUAeA==\r\n"));
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    const cleartext_cred_t *e = find(&s, "SMTP", "dave");
    ASSERT(e != NULL);
    ASSERT_EQ(e->has_password, 1);
}

/* ── Telnet: flagged as cleartext protocol, no username ──── */
static void test_telnet_flagged(void) {
    cleartext_snoop_clear();
    ASSERT(obs("10.0.0.5", 40005, "10.0.0.9", 23, "login: "));
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    const cleartext_cred_t *e = find(&s, "TELNET", "");
    ASSERT(e != NULL);
    ASSERT_EQ(e->has_password, 0);
}

/* ── Non-cleartext port is ignored ───────────────────────── */
static void test_https_port_ignored(void) {
    cleartext_snoop_clear();
    ASSERT_EQ(obs("10.0.0.5", 40006, "10.0.0.9", 443,
                  "Authorization: Basic dXNlcjpwYXNz"), 0);
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    ASSERT_EQ(s.cleartext_cred_count, 0);
}

/* ── Dedup: same flow+user collapses, count increments ───── */
static void test_dedup_increments_count(void) {
    cleartext_snoop_clear();
    obs("10.0.0.5", 40007, "10.0.0.9", 110, "USER sam\r\n");
    obs("10.0.0.5", 40007, "10.0.0.9", 110, "USER sam\r\n");
    sloth_state_t s; memset(&s, 0, sizeof(s));
    cleartext_snoop_snapshot(&s);
    const cleartext_cred_t *e = find(&s, "POP3", "sam");
    ASSERT(e != NULL);
    ASSERT_EQ(e->count, 2);
    ASSERT_EQ(s.cleartext_cred_count, 1);
}

void run_cleartext_snoop_tests(void) {
    TEST_SUITE("cleartext_snoop detection");
    RUN_TEST(test_http_basic);
    RUN_TEST(test_http_no_auth_header_ignored);
    RUN_TEST(test_ftp_user_then_pass);
    RUN_TEST(test_pop3_user);
    RUN_TEST(test_imap_login);
    RUN_TEST(test_smtp_auth_plain);
    RUN_TEST(test_telnet_flagged);
    RUN_TEST(test_https_port_ignored);
    RUN_TEST(test_dedup_increments_count);
}
