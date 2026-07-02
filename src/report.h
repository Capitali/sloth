#ifndef REPORT_H
#define REPORT_H

#include <stdio.h>
#include "sloth.h"

/* Write a Markdown security-posture report for the current state to `f`:
 * alert summary + ATT&CK techniques, asset-risk rollup, and cleartext
 * credential exposures. Pure formatter — reads state, writes `f`, no I/O
 * of its own beyond the stream. */
void report_write(const sloth_state_t *s, FILE *f);

#endif /* REPORT_H */
