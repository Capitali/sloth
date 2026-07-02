#include <string.h>
#include <time.h>
#include "runner.h"
#include "sloth.h"
#include "devices.h"
#include "views/devices.h"

static void add_arp(sloth_state_t *s, const char *ip, const uint8_t mac[6]) {
    arp_entry_t *e = &s->arp_entries[s->arp_count++];
    snprintf(e->ip, sizeof(e->ip), "%s", ip);
    memcpy(e->mac, mac, 6);
    snprintf(e->iface, sizeof(e->iface), "eth0");
}

static void add_dhcp(sloth_state_t *s, const char *ip, const char *host) {
    dhcp_lease_t *L = &s->dhcp_leases[s->dhcp_count++];
    snprintf(L->ip,       sizeof(L->ip),       "%s", ip);
    snprintf(L->hostname, sizeof(L->hostname), "%s", host);
}

static void add_probe(sloth_state_t *s, const uint8_t mac[6], const char *ssid,
                       int frames) {
    probe_client_t *p = &s->probe_clients[s->probe_count++];
    memcpy(p->mac, mac, 6);
    snprintf(p->ssid, sizeof(p->ssid), "%s", ssid);
    p->frame_count = frames;
    p->last_seen   = time(NULL);
}

static void add_beacon(sloth_state_t *s, const uint8_t bssid[6], int sig) {
    beacon_ap_t *b = &s->beacon_aps[s->beacon_count++];
    memcpy(b->bssid, bssid, 6);
    b->signal_dbm = (int8_t)sig;
    b->last_seen  = time(NULL);
}

static int find_by_mac(const sloth_state_t *s, const uint8_t mac[6]) {
    for (int i = 0; i < s->device_count; i++)
        if (memcmp(s->devices[i].mac, mac, 6) == 0) return i;
    return -1;
}

/* ── Basic upsert ────────────────────────────────────────── */

static void test_empty_state_yields_zero_devices(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    devices_update(&s);
    ASSERT_EQ(s.device_count, 0);
}

static void test_arp_creates_device(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t mac[6] = { 0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33 };
    add_arp(&s, "192.168.1.100", mac);
    devices_update(&s);
    ASSERT_EQ(s.device_count, 1);
    ASSERT(find_by_mac(&s, mac) >= 0);
    ASSERT_STR(s.devices[0].ip, "192.168.1.100");
    ASSERT((s.devices[0].sources & DEV_SRC_ARP) != 0);
}

static void test_dhcp_attaches_hostname_via_arp_bridge(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t mac[6] = { 0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33 };
    add_arp (&s, "192.168.1.100", mac);
    add_dhcp(&s, "192.168.1.100", "raspberrypi");
    devices_update(&s);
    int idx = find_by_mac(&s, mac);
    ASSERT(idx >= 0);
    ASSERT_STR(s.devices[idx].hostname, "raspberrypi");
    ASSERT((s.devices[idx].sources & DEV_SRC_DHCP) != 0);
}

static void test_dhcp_without_arp_does_not_create_device(void) {
    /* DHCP lacks a MAC, so it can only enrich devices already known via ARP. */
    sloth_state_t s; memset(&s, 0, sizeof(s));
    add_dhcp(&s, "192.168.1.100", "raspberrypi");
    devices_update(&s);
    ASSERT_EQ(s.device_count, 0);
}

static void test_beacon_marks_as_ap(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t bssid[6] = { 0xa4, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5 };
    add_beacon(&s, bssid, -55);
    devices_update(&s);
    int idx = find_by_mac(&s, bssid);
    ASSERT(idx >= 0);
    ASSERT_EQ(s.devices[idx].is_ap, 1);
    ASSERT_EQ(s.devices[idx].signal_dbm, -55);
    ASSERT((s.devices[idx].sources & DEV_SRC_BEACON) != 0);
}

static void test_probe_records_ssid_and_count(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t mac[6] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 };
    add_probe(&s, mac, "CoffeeShopWifi", 7);
    devices_update(&s);
    int idx = find_by_mac(&s, mac);
    ASSERT(idx >= 0);
    ASSERT_STR(s.devices[idx].last_ssid, "CoffeeShopWifi");
    ASSERT_EQ(s.devices[idx].probe_count, 7);
    ASSERT((s.devices[idx].sources & DEV_SRC_PROBE) != 0);
}

/* ── Cross-source dedup ──────────────────────────────────── */

static void test_arp_and_probe_share_one_device(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t mac[6] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 };
    add_arp  (&s, "192.168.1.50", mac);
    add_probe(&s, mac, "ssid", 3);
    devices_update(&s);
    ASSERT_EQ(s.device_count, 1);
    int idx = find_by_mac(&s, mac);
    ASSERT(idx >= 0);
    int srcs = s.devices[idx].sources;
    ASSERT((srcs & DEV_SRC_ARP)   != 0);
    ASSERT((srcs & DEV_SRC_PROBE) != 0);
}

static void test_distinct_macs_create_distinct_devices(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t a[6] = { 0xaa, 0,0,0,0, 1 };
    uint8_t b[6] = { 0xaa, 0,0,0,0, 2 };
    add_arp(&s, "192.168.1.10", a);
    add_arp(&s, "192.168.1.11", b);
    devices_update(&s);
    ASSERT_EQ(s.device_count, 2);
}

static void test_zero_mac_skipped(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t zero[6] = { 0, 0, 0, 0, 0, 0 };
    add_arp(&s, "192.168.1.99", zero);
    devices_update(&s);
    ASSERT_EQ(s.device_count, 0);
}

/* ── View ────────────────────────────────────────────────── */

static void test_view_draw_empty(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    view_devices_draw(&s);
    ASSERT(1);
}

static void test_view_draw_populated(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t mac1[6] = { 0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33 };
    uint8_t mac2[6] = { 0xdc, 0xa6, 0x32, 0x00, 0x00, 0x01 };
    uint8_t bssid[6] = { 0xa4, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5 };
    add_arp   (&s, "192.168.1.100", mac1);
    add_arp   (&s, "192.168.1.101", mac2);
    add_dhcp  (&s, "192.168.1.100", "raspberrypi");
    add_beacon(&s, bssid, -42);
    devices_update(&s);
    ASSERT_EQ(s.device_count, 3);
    view_devices_draw(&s);
}

static void test_view_nav(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t a[6] = { 0xa, 0,0,0,0, 1 };
    uint8_t b[6] = { 0xa, 0,0,0,0, 2 };
    add_arp(&s, "192.168.1.1", a);
    add_arp(&s, "192.168.1.2", b);
    devices_update(&s);
    ASSERT_EQ(s.device_sel, 0);
    view_devices_key(&s, SLOTH_KEY_DOWN);
    ASSERT_EQ(s.device_sel, 1);
    view_devices_key(&s, SLOTH_KEY_UP);
    ASSERT_EQ(s.device_sel, 0);
    view_devices_key(&s, SLOTH_KEY_UP);   /* clamped */
    ASSERT_EQ(s.device_sel, 0);
}

/* ── Risk scoring ────────────────────────────────────────── */

/* A fully-identified managed host scores zero. */
static void test_risk_managed_host_is_zero(void) {
    device_t d; memset(&d, 0, sizeof(d));
    d.mac[0] = 0xb8;                    /* real (universally-administered) OUI */
    snprintf(d.vendor,   sizeof(d.vendor),   "Apple");
    snprintf(d.hostname, sizeof(d.hostname), "macbook");
    d.sources = DEV_SRC_ARP | DEV_SRC_DHCP;
    uint16_t f; int r = device_risk_score(&d, &f);
    ASSERT_EQ(r, 0);
    ASSERT_EQ((int)f, 0);
    ASSERT_EQ(device_risk_tier(r), 0);
}

/* An access point from an unresolved vendor is high risk. */
static void test_risk_unrecognized_ap_is_high(void) {
    device_t d; memset(&d, 0, sizeof(d));
    d.mac[0] = 0x00;                    /* real MAC, but vendor unresolved */
    d.is_ap = 1;
    d.sources = DEV_SRC_BEACON;
    uint16_t f; int r = device_risk_score(&d, &f);
    /* UNRECOGNIZED_AP (30) + UNKNOWN_VENDOR (10) = 40 */
    ASSERT_EQ(r, 40);
    ASSERT((f & RISK_UNRECOGNIZED_AP) != 0);
    ASSERT((f & RISK_UNKNOWN_VENDOR) != 0);
    ASSERT_EQ(device_risk_tier(r), 3);
    char code[6]; device_risk_code(f, code);
    ASSERT_STR(code, "AU");
}

/* A MAC-randomised phone that only probes lands in medium, not high. */
static void test_risk_random_mac_probe_is_medium(void) {
    device_t d; memset(&d, 0, sizeof(d));
    d.mac[0] = 0x02;                    /* locally-administered (randomised) */
    d.sources = DEV_SRC_PROBE;          /* probing only, never on the LAN */
    uint16_t f; int r = device_risk_score(&d, &f);
    /* RANDOMIZED_MAC (5) + PROBE_ONLY (10) + NO_IDENTITY (5) = 20.
     * UNKNOWN_VENDOR must NOT be added (randomisation explains it). */
    ASSERT_EQ(r, 20);
    ASSERT((f & RISK_RANDOMIZED_MAC) != 0);
    ASSERT((f & RISK_PROBE_ONLY) != 0);
    ASSERT_EQ((int)(f & RISK_UNKNOWN_VENDOR), 0);
    ASSERT_EQ(device_risk_tier(r), 2);
}

/* Unknown vendor on a hostnamed LAN host is only a low nudge. */
static void test_risk_unknown_vendor_is_low(void) {
    device_t d; memset(&d, 0, sizeof(d));
    d.mac[0] = 0x00;
    snprintf(d.hostname, sizeof(d.hostname), "printer");
    d.sources = DEV_SRC_ARP;
    uint16_t f; int r = device_risk_score(&d, &f);
    ASSERT_EQ(r, 10);                   /* UNKNOWN_VENDOR only */
    ASSERT_EQ(device_risk_tier(r), 1);
    char code[6]; device_risk_code(f, code);
    ASSERT_STR(code, "U");
}

static void test_risk_tier_thresholds(void) {
    ASSERT_EQ(device_risk_tier(0),   0);
    ASSERT_EQ(device_risk_tier(19),  1);
    ASSERT_EQ(device_risk_tier(20),  2);
    ASSERT_EQ(device_risk_tier(39),  2);
    ASSERT_EQ(device_risk_tier(40),  3);
    ASSERT_EQ(device_risk_tier(100), 3);
}

static void test_risk_null_and_empty_code(void) {
    ASSERT_EQ(device_risk_score(NULL, NULL), 0);
    char code[6]; device_risk_code(0, code);
    ASSERT_STR(code, "");
}

/* devices_update must populate each device's risk field via the same fn. */
static void test_devices_update_populates_risk(void) {
    sloth_state_t s; memset(&s, 0, sizeof(s));
    uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };  /* randomised */
    add_probe(&s, mac, "cafe-wifi", 3);
    devices_update(&s);
    ASSERT_EQ(s.device_count, 1);
    int idx = find_by_mac(&s, mac);
    ASSERT(idx >= 0);
    ASSERT_EQ(s.devices[idx].risk,
              device_risk_score(&s.devices[idx], NULL));
    ASSERT(s.devices[idx].risk > 0);   /* randomised, probe-only → nonzero */
}

void run_devices_tests(void) {
    TEST_SUITE("devices upsert");
    RUN_TEST(test_empty_state_yields_zero_devices);
    RUN_TEST(test_arp_creates_device);
    RUN_TEST(test_dhcp_attaches_hostname_via_arp_bridge);
    RUN_TEST(test_dhcp_without_arp_does_not_create_device);
    RUN_TEST(test_beacon_marks_as_ap);
    RUN_TEST(test_probe_records_ssid_and_count);

    TEST_SUITE("devices dedup");
    RUN_TEST(test_arp_and_probe_share_one_device);
    RUN_TEST(test_distinct_macs_create_distinct_devices);
    RUN_TEST(test_zero_mac_skipped);

    TEST_SUITE("devices risk scoring");
    RUN_TEST(test_risk_managed_host_is_zero);
    RUN_TEST(test_risk_unrecognized_ap_is_high);
    RUN_TEST(test_risk_random_mac_probe_is_medium);
    RUN_TEST(test_risk_unknown_vendor_is_low);
    RUN_TEST(test_risk_tier_thresholds);
    RUN_TEST(test_risk_null_and_empty_code);
    RUN_TEST(test_devices_update_populates_risk);

    TEST_SUITE("view_devices");
    RUN_TEST(test_view_draw_empty);
    RUN_TEST(test_view_draw_populated);
    RUN_TEST(test_view_nav);
}
