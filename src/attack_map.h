#ifndef ATTACK_MAP_H
#define ATTACK_MAP_H

#include "sloth.h"

/* Maps each alert type to an indicative MITRE ATT&CK technique so findings
 * speak the language security teams report in. The mapping is a best-fit
 * label for triage, not a formal classification. Both functions are total
 * over alert_type_t and safe for out-of-range input. */

const char *attack_technique_id(alert_type_t t);    /* e.g. "T1110" ("-" if none) */
const char *attack_technique_name(alert_type_t t);  /* e.g. "Brute Force" ("" if none) */

#endif /* ATTACK_MAP_H */
