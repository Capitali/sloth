#ifndef CLEARTEXT_SNOOP_H
#define CLEARTEXT_SNOOP_H

#include <stdint.h>
#include "sloth.h"

/* Passive detector for credentials / logins carried over cleartext
 * protocols: HTTP Basic auth, FTP, POP3, IMAP, SMTP AUTH, and Telnet.
 * The point is exposure ("user X's password crossed the wire to Y in the
 * clear"), so passwords are never stored — only the username and the fact
 * that a password token was present. Any hit fires ALERT_CLEARTEXT_CREDS.
 *
 * Deliberately out of scope: NTLM/Kerberos (not cleartext), decoding the
 * password itself, and stateful multi-packet SASL exchanges beyond the
 * single-segment forms handled here. */

/* Inspect one TCP payload (no TCP header). Direction is client->server:
 * server_ip/port are taken as the destination. Returns 1 if a cleartext
 * credential exposure was recognised and recorded, 0 otherwise. Safe to
 * call on any TCP payload — the port + content checks are the gate. */
int  cleartext_observe(const char *src_ip, uint16_t src_port,
                       const char *dst_ip, uint16_t dst_port,
                       const uint8_t *payload, int len);

void cleartext_snoop_snapshot(sloth_state_t *s);
void cleartext_snoop_clear   (void);

#endif /* CLEARTEXT_SNOOP_H */
