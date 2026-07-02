#ifndef VIEWS_IFACE_H
#define VIEWS_IFACE_H
#include "sloth.h"
void view_iface_draw(const sloth_state_t *s);
void view_iface_key(sloth_state_t *s, int key);

/* True if `name` has been de-selected ("hidden") in the interfaces view.
 * Hidden interfaces are excluded from the dashboard band and aggregates,
 * not just the interfaces list. */
int  iface_is_hidden(const sloth_state_t *s, const char *name);
#endif
