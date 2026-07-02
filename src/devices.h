#ifndef DEVICES_H
#define DEVICES_H

#include "sloth.h"

/* Synthesize the device table from existing per-source state (ARP, DHCP,
 * beacons, probes, WiFi stations) and fill s->devices.
 * Deduplicates by MAC. Pulls hostname from DHCP via ARP-resolved IP,
 * vendor from the embedded OUI table. Safe to call once per poll. */
void devices_update(sloth_state_t *s);

/* Composite passive risk score (0–100) for a device, from its observed
 * attributes. Writes the RISK_* reason bitmask to *flags (may be NULL).
 * Pure — no global/OUI state — so it is directly unit-testable. */
int device_risk_score(const device_t *d, uint16_t *flags);

/* Risk tier for a score: 0 none, 1 low, 2 medium, 3 high. */
int device_risk_tier(int score);

/* Compact reason code (one letter per set flag, severity order) into out[6],
 * e.g. "AU" for unrecognized-AP + unknown-vendor. "" when no flags. */
void device_risk_code(uint16_t flags, char out[6]);

#endif /* DEVICES_H */
