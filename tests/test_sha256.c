#include <string.h>
#include "runner.h"
#include "sha256.h"

/* ── FIPS 180-4 / NIST test vectors ──────────────────────── */

static void test_sha256_empty(void) {
    char hex[65];
    sha256_hex((const uint8_t *)"", 0, hex);
    ASSERT_STR(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

static void test_sha256_abc(void) {
    char hex[65];
    sha256_hex((const uint8_t *)"abc", 3, hex);
    ASSERT_STR(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

static void test_sha256_two_blocks(void) {
    /* 56-byte message — exercises the multi-block path + padding boundary. */
    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    char hex[65];
    sha256_hex((const uint8_t *)m, strlen(m), hex);
    ASSERT_STR(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

static void test_sha256_incremental_matches_oneshot(void) {
    /* Feeding in two chunks must equal a single update. */
    sha256_ctx_t c; uint8_t d[32]; char hex_a[65], hex_b[65];
    sha256_init(&c);
    sha256_update(&c, (const uint8_t *)"ab", 2);
    sha256_update(&c, (const uint8_t *)"c", 1);
    sha256_final(&c, d);
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { hex_a[i*2] = hexd[d[i]>>4]; hex_a[i*2+1] = hexd[d[i]&0xf]; }
    hex_a[64] = '\0';
    sha256_hex((const uint8_t *)"abc", 3, hex_b);
    ASSERT_STR(hex_a, hex_b);
}

/* ── JA4 reference vectors (FoxIO technical_details/JA4.md) ───
   These pin both the hash and the JA4_b/JA4_c 12-hex truncation to the
   canonical FoxIO worked example, independent of our parser. */

static void assert_sha256_trunc12(const char *in, const char *want12) {
    char hex[65];
    sha256_hex((const uint8_t *)in, strlen(in), hex);
    char got[13];
    memcpy(got, hex, 12); got[12] = '\0';
    ASSERT_STR(got, want12);
}

static void test_ja4_b_reference(void) {
    /* sorted cipher list → JA4_b */
    assert_sha256_trunc12(
        "002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9",
        "8daaf6152771");
}

static void test_ja4_c_reference(void) {
    /* sorted extensions + '_' + in-order signature algorithms → JA4_c */
    assert_sha256_trunc12(
        "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"
        "_0403,0804,0401,0503,0805,0501,0806,0601",
        "e5627efa2ab1");
}

void run_sha256_tests(void) {
    TEST_SUITE("sha256 NIST vectors");
    RUN_TEST(test_sha256_empty);
    RUN_TEST(test_sha256_abc);
    RUN_TEST(test_sha256_two_blocks);
    RUN_TEST(test_sha256_incremental_matches_oneshot);

    TEST_SUITE("sha256 JA4 reference vectors");
    RUN_TEST(test_ja4_b_reference);
    RUN_TEST(test_ja4_c_reference);
}
