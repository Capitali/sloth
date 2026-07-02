#include <string.h>
#include <time.h>
#include "report.h"
#include "attack_map.h"
#include "devices.h"

static const char *sev_name(alert_sev_t sev) {
    switch (sev) {
    case ALERT_SEV_CRIT: return "CRIT";
    case ALERT_SEV_WARN: return "WARN";
    case ALERT_SEV_LOW:  return "LOW";
    default:             return "?";
    }
}

static const char *tier_name(int tier) {
    switch (tier) {
    case 3:  return "high";
    case 2:  return "medium";
    case 1:  return "low";
    default: return "none";
    }
}

void report_write(const sloth_state_t *s, FILE *f) {
    if (!s || !f) return;

    fprintf(f, "# sloth security posture report\n\n");
    time_t now = time(NULL);
    struct tm *tm = localtime(&now);
    if (tm) {
        char ts[32];
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm);
        fprintf(f, "Generated: %s\n\n", ts);
    }

    /* ── Alerts ── */
    int crit = 0, warn = 0, low = 0;
    for (int i = 0; i < s->alert_count; i++) {
        switch (s->alerts[i].sev) {
        case ALERT_SEV_CRIT: crit++; break;
        case ALERT_SEV_WARN: warn++; break;
        default:             low++;  break;
        }
    }
    fprintf(f, "## Alerts\n\n");
    fprintf(f, "- CRIT: %d\n- WARN: %d\n- LOW:  %d\n- Total: %d\n\n",
            crit, warn, low, s->alert_count);

    if (s->alert_count > 0) {
        fprintf(f, "| Sev | Alert | ATT&CK | Hits | Detail |\n");
        fprintf(f, "|-----|-------|--------|------|--------|\n");
        for (int i = 0; i < s->alert_count; i++) {
            const alert_t *a = &s->alerts[i];
            fprintf(f, "| %s | %s | %s %s | %d | %s |\n",
                    sev_name(a->sev), a->title,
                    attack_technique_id(a->type), attack_technique_name(a->type),
                    a->count, a->detail);
        }
        fprintf(f, "\n");

        /* Unique ATT&CK techniques observed. */
        const char *seen[ALERT_TYPE_COUNT];
        int nseen = 0;
        fprintf(f, "### ATT&CK techniques observed\n\n");
        for (int i = 0; i < s->alert_count; i++) {
            const char *id = attack_technique_id(s->alerts[i].type);
            int dup = 0;
            for (int j = 0; j < nseen; j++)
                if (strcmp(seen[j], id) == 0) { dup = 1; break; }
            if (dup) continue;
            seen[nseen++] = id;
            fprintf(f, "- %s %s\n", id, attack_technique_name(s->alerts[i].type));
        }
        fprintf(f, "\n");
    }

    /* ── Asset risk ── */
    int th = 0, tm2 = 0, tl = 0;
    for (int i = 0; i < s->device_count; i++) {
        int t = device_risk_tier(s->devices[i].risk);
        if (t == 3) th++; else if (t == 2) tm2++; else if (t == 1) tl++;
    }
    fprintf(f, "## Asset risk\n\n");
    fprintf(f, "- Devices: %d (high: %d, medium: %d, low: %d)\n\n",
            s->device_count, th, tm2, tl);
    if (th + tm2 > 0) {
        fprintf(f, "| Risk | MAC | IP | Vendor | Hostname | Reasons |\n");
        fprintf(f, "|------|-----|----|--------|----------|--------|\n");
        for (int i = 0; i < s->device_count; i++) {
            const device_t *d = &s->devices[i];
            if (device_risk_tier(d->risk) < 2) continue;   /* medium+ only */
            char mac[20];
            snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                     d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5]);
            char code[6]; device_risk_code(d->risk_flags, code);
            fprintf(f, "| %d (%s) | %s | %s | %s | %s | %s |\n",
                    d->risk, tier_name(device_risk_tier(d->risk)), mac,
                    d->ip[0] ? d->ip : "-", d->vendor[0] ? d->vendor : "?",
                    d->hostname[0] ? d->hostname : "-", code);
        }
        fprintf(f, "\n");
    }

    /* ── Cleartext credential exposure ── */
    fprintf(f, "## Cleartext credential exposure\n\n");
    if (s->cleartext_cred_count == 0) {
        fprintf(f, "None observed.\n\n");
    } else {
        fprintf(f, "| Proto | User | Client | Server:port | Password on wire |\n");
        fprintf(f, "|-------|------|--------|-------------|------------------|\n");
        for (int i = 0; i < s->cleartext_cred_count; i++) {
            const cleartext_cred_t *e = &s->cleartext_creds[i];
            fprintf(f, "| %s | %s | %s | %s:%u | %s |\n",
                    e->proto, e->user[0] ? e->user : "-", e->client_ip,
                    e->server_ip, (unsigned)e->server_port,
                    e->has_password ? "yes" : "no");
        }
        fprintf(f, "\n");
    }
}
