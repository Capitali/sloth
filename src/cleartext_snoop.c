#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <pthread.h>
#include "sloth.h"
#include "cleartext_snoop.h"
#include "jsonl.h"

/* ── Module state ────────────────────────────────────────── */

static cleartext_cred_t g_log[MAX_CLEARTEXT_CREDS];
static int              g_count = 0;
static pthread_mutex_t  g_mu    = PTHREAD_MUTEX_INITIALIZER;

/* ── Small helpers ───────────────────────────────────────── */

static int is_b64(int c) {
    return isalnum(c) || c == '+' || c == '/' || c == '=';
}

/* Case-insensitive search for NUL-terminated `needle` in payload. */
static const uint8_t *ci_find(const uint8_t *hay, int haylen, const char *needle) {
    int nlen = (int)strlen(needle);
    if (nlen == 0 || nlen > haylen) return NULL;
    for (int i = 0; i + nlen <= haylen; i++) {
        int j = 0;
        while (j < nlen && tolower(hay[i + j]) == tolower((unsigned char)needle[j])) j++;
        if (j == nlen) return hay + i;
    }
    return NULL;
}

/* Case-insensitive prefix test on a line. */
static int ci_prefix(const uint8_t *line, int ll, const char *pfx) {
    int n = (int)strlen(pfx);
    if (ll < n) return 0;
    for (int i = 0; i < n; i++)
        if (tolower(line[i]) != tolower((unsigned char)pfx[i])) return 0;
    return 1;
}

/* Decode base64 into out[outsz]; returns decoded length or -1. */
static int b64_decode(const char *in, int inlen, uint8_t *out, int outsz) {
    static const char *T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int val = 0, bits = 0, ol = 0;
    for (int i = 0; i < inlen; i++) {
        char c = in[i];
        if (c == '=') break;
        const char *p = memchr(T, c, 64);
        if (!p) return -1;
        val = (val << 6) | (int)(p - T);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (ol >= outsz) return -1;
            out[ol++] = (uint8_t)((val >> bits) & 0xff);
        }
    }
    return ol;
}

/* Copy the remainder of a line after `skip` bytes into out (trimmed). */
static void take_rest(const uint8_t *line, int ll, int skip, char *out, int outsz) {
    int i = skip;
    while (i < ll && (line[i] == ' ' || line[i] == '\t')) i++;
    int o = 0;
    for (; i < ll && o < outsz - 1; i++) {
        if (line[i] == ' ' || line[i] == '\t' || line[i] == '\r') break;
        out[o++] = (char)line[i];
    }
    out[o] = '\0';
}

/* ── Record / dedup ──────────────────────────────────────── */

static void record(const char *client, const char *server, uint16_t port,
                   const char *proto, const char *user, int has_pw) {
    time_t now = time(NULL);
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_count; i++) {
        cleartext_cred_t *e = &g_log[i];
        if (e->server_port == port &&
            strcmp(e->client_ip, client) == 0 &&
            strcmp(e->server_ip, server) == 0 &&
            strcmp(e->proto, proto) == 0 &&
            strcmp(e->user, user) == 0) {
            e->count++;
            e->last_seen = now;
            if (has_pw) e->has_password = 1;
            pthread_mutex_unlock(&g_mu);
            return;
        }
    }
    if (g_count >= MAX_CLEARTEXT_CREDS) { pthread_mutex_unlock(&g_mu); return; }
    cleartext_cred_t *e = &g_log[g_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->client_ip, sizeof(e->client_ip), "%s", client ? client : "");
    snprintf(e->server_ip, sizeof(e->server_ip), "%s", server ? server : "");
    e->server_port  = port;
    snprintf(e->proto, sizeof(e->proto), "%s", proto);
    snprintf(e->user,  sizeof(e->user),  "%s", user ? user : "");
    e->has_password = has_pw;
    e->first_seen = e->last_seen = now;
    e->count = 1;
    cleartext_cred_t copy = *e;
    pthread_mutex_unlock(&g_mu);
    jsonl_emit_cleartext(&copy);
}

/* Mark the most-recent record for this flow+proto as password-bearing
 * (used when USER and PASS arrive in separate segments). */
static void mark_password(const char *client, const char *server,
                          uint16_t port, const char *proto) {
    pthread_mutex_lock(&g_mu);
    for (int i = g_count - 1; i >= 0; i--) {
        cleartext_cred_t *e = &g_log[i];
        if (e->server_port == port &&
            strcmp(e->client_ip, client) == 0 &&
            strcmp(e->server_ip, server) == 0 &&
            strcmp(e->proto, proto) == 0) {
            e->has_password = 1;
            pthread_mutex_unlock(&g_mu);
            return;
        }
    }
    pthread_mutex_unlock(&g_mu);
}

/* ── Per-protocol detection ──────────────────────────────── */

/* USER/PASS line protocols (FTP, POP3). */
static int snoop_userpass(const char *cl, const char *sv, uint16_t port,
                          const char *proto, const uint8_t *p, int len) {
    int hit = 0, i = 0;
    while (i < len) {
        int j = i; while (j < len && p[j] != '\n') j++;
        const uint8_t *line = p + i; int ll = j - i;
        if (ci_prefix(line, ll, "USER ")) {
            char user[64]; take_rest(line, ll, 5, user, sizeof(user));
            if (user[0]) { record(cl, sv, port, proto, user, 0); hit = 1; }
        } else if (ci_prefix(line, ll, "PASS ")) {
            mark_password(cl, sv, port, proto); hit = 1;
        }
        i = j + 1;
    }
    return hit;
}

/* IMAP: "<tag> LOGIN <user> <pass>". */
static int snoop_imap(const char *cl, const char *sv, uint16_t port,
                      const uint8_t *p, int len) {
    const uint8_t *lg = ci_find(p, len, " LOGIN ");
    if (!lg) return 0;
    int off = (int)(lg - p) + 7;
    /* remainder of this line */
    int end = off; while (end < len && p[end] != '\n' && p[end] != '\r') end++;
    char user[64]; int uo = 0, i = off;
    while (i < end && (p[i] == ' ' || p[i] == '"')) i++;
    while (i < end && uo < 63 && p[i] != ' ' && p[i] != '"') user[uo++] = (char)p[i++];
    user[uo] = '\0';
    while (i < end && (p[i] == ' ' || p[i] == '"')) i++;
    int has_pw = (i < end);   /* a second token means a password followed */
    if (!user[0]) return 0;
    record(cl, sv, port, "IMAP", user, has_pw);
    return 1;
}

/* SMTP: "AUTH PLAIN <base64(authzid\0authcid\0passwd)>". */
static int snoop_smtp(const char *cl, const char *sv, uint16_t port,
                      const uint8_t *p, int len) {
    const uint8_t *a = ci_find(p, len, "AUTH PLAIN ");
    if (!a) return 0;
    int off = (int)(a - p) + 11;
    char tok[512]; int tl = 0;
    for (int i = off; i < len && tl < 511 && is_b64(p[i]); i++) tok[tl++] = (char)p[i];
    uint8_t dec[512]; int dl = b64_decode(tok, tl, dec, sizeof(dec));
    if (dl <= 0) return 0;
    /* fields are NUL-separated: authzid \0 authcid \0 passwd */
    int f = 0, start = 0; char authcid[64] = "";
    for (int i = 0; i <= dl; i++) {
        if (i == dl || dec[i] == '\0') {
            if (f == 1) {   /* authcid */
                int n = i - start; if (n > 63) n = 63;
                memcpy(authcid, dec + start, (size_t)n); authcid[n] = '\0';
            }
            f++; start = i + 1;
        }
    }
    if (!authcid[0]) return 0;
    record(cl, sv, port, "SMTP", authcid, 1);
    return 1;
}

/* HTTP Basic: "Authorization: Basic <base64(user:pass)>". */
static int snoop_http_basic(const char *cl, const char *sv, uint16_t port,
                            const uint8_t *p, int len) {
    const uint8_t *a = ci_find(p, len, "authorization: basic ");
    if (!a) return 0;
    int off = (int)(a - p) + 21;
    char tok[512]; int tl = 0;
    for (int i = off; i < len && tl < 511 && is_b64(p[i]); i++) tok[tl++] = (char)p[i];
    uint8_t dec[512]; int dl = b64_decode(tok, tl, dec, sizeof(dec));
    if (dl <= 0) return 0;
    char user[64]; int uo = 0, has_pw = 0;
    for (int i = 0; i < dl; i++) {
        if (dec[i] == ':') { has_pw = (i < dl - 1); break; }
        if (uo < 63) user[uo++] = (char)dec[i];
    }
    user[uo] = '\0';
    if (!user[0]) return 0;
    record(cl, sv, port, "HTTP", user, has_pw);
    return 1;
}

/* ── Public ──────────────────────────────────────────────── */

int cleartext_observe(const char *src_ip, uint16_t src_port,
                      const char *dst_ip, uint16_t dst_port,
                      const uint8_t *payload, int len) {
    (void)src_port;
    if (!payload || len < 3 || !dst_ip) return 0;
    const char *cl = src_ip ? src_ip : "";
    const char *sv = dst_ip;
    uint16_t    sp = dst_port;   /* client -> server: server is the destination */

    switch (sp) {
    case 21:  return snoop_userpass(cl, sv, sp, "FTP",  payload, len);
    case 110: return snoop_userpass(cl, sv, sp, "POP3", payload, len);
    case 143: return snoop_imap(cl, sv, sp, payload, len);
    case 25:
    case 587: return snoop_smtp(cl, sv, sp, payload, len);
    case 80:
    case 8000:
    case 8080:
    case 8888: return snoop_http_basic(cl, sv, sp, payload, len);
    case 23:  /* Telnet: flag the plaintext session; creds aren't extractable. */
        record(cl, sv, sp, "TELNET", "", 0);
        return 1;
    default:  return 0;
    }
}

void cleartext_snoop_snapshot(sloth_state_t *s) {
    if (!s) return;
    pthread_mutex_lock(&g_mu);
    int n = g_count < MAX_CLEARTEXT_CREDS ? g_count : MAX_CLEARTEXT_CREDS;
    for (int i = 0; i < n; i++) s->cleartext_creds[i] = g_log[i];
    s->cleartext_cred_count = n;
    pthread_mutex_unlock(&g_mu);
}

void cleartext_snoop_clear(void) {
    pthread_mutex_lock(&g_mu);
    g_count = 0;
    pthread_mutex_unlock(&g_mu);
}
