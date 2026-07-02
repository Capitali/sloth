#include "attack_map.h"

/* Indicative ATT&CK technique per alert type. Indexed by alert_type_t; keep
 * in sync with the enum in include/sloth.h. */

typedef struct { const char *id; const char *name; } technique_t;

static const technique_t MAP[ALERT_TYPE_COUNT] = {
    [ALERT_TYPE_PORT_SCAN]             = { "T1046",     "Network Service Discovery" },
    [ALERT_TYPE_DEAUTH_FLOOD]          = { "T1498",     "Network Denial of Service" },
    [ALERT_TYPE_NXDOMAIN_BURST]        = { "T1568",     "Dynamic Resolution" },
    [ALERT_TYPE_THREAT_DOMAIN]         = { "T1071.004", "Application Layer Protocol: DNS" },
    [ALERT_TYPE_THREAT_IP]             = { "T1071",     "Application Layer Protocol" },
    [ALERT_TYPE_BEACONING]             = { "T1071",     "Application Layer Protocol" },
    [ALERT_TYPE_DGA_DOMAIN]            = { "T1568.002", "Domain Generation Algorithms" },
    [ALERT_TYPE_ARP_SPOOF]             = { "T1557.002", "AiTM: ARP Cache Poisoning" },
    [ALERT_TYPE_ROGUE_DHCP]            = { "T1557",     "Adversary-in-the-Middle" },
    [ALERT_TYPE_ROGUE_RA]              = { "T1557",     "Adversary-in-the-Middle" },
    [ALERT_TYPE_SMB1_USE]              = { "T1210",     "Exploitation of Remote Services" },
    [ALERT_TYPE_KERB_PREAUTH_BURST]    = { "T1110",     "Brute Force" },
    [ALERT_TYPE_LDAP_SEARCH_FLOOD]     = { "T1087",     "Account Discovery" },
    [ALERT_TYPE_BGP_NOTIFICATION_BURST]= { "T1498",     "Network Denial of Service" },
    [ALERT_TYPE_SSH_BRUTE_FORCE]       = { "T1110",     "Brute Force" },
    [ALERT_TYPE_RDP_BRUTE_FORCE]       = { "T1110",     "Brute Force" },
    [ALERT_TYPE_SNMP_COMMUNITY_BRUTE]  = { "T1110",     "Brute Force" },
    [ALERT_TYPE_MQTT_BROKER_BRUTE]     = { "T1110",     "Brute Force" },
    [ALERT_TYPE_EVIL_TWIN]             = { "T1557",     "Adversary-in-the-Middle" },
    [ALERT_TYPE_EVIL_TWIN_PROXIMITY]   = { "T1557",     "Adversary-in-the-Middle" },
    [ALERT_TYPE_KARMA_AP]              = { "T1557",     "Adversary-in-the-Middle" },
    [ALERT_TYPE_DNS_TUNNEL]            = { "T1071.004", "Application Layer Protocol: DNS" },
    [ALERT_TYPE_PROBE_FLOOD]           = { "T1595",     "Active Scanning" },
    [ALERT_TYPE_ATTACK_TOOL_UA]        = { "T1595",     "Active Scanning" },
    [ALERT_TYPE_ATTACK_PATH]           = { "T1557",     "Adversary-in-the-Middle" },
    [ALERT_TYPE_WEAK_TLS]              = { "T1040",     "Network Sniffing" },
    [ALERT_TYPE_CLEARTEXT_CREDS]       = { "T1040",     "Network Sniffing" },
};

const char *attack_technique_id(alert_type_t t) {
    if ((int)t < 0 || t >= ALERT_TYPE_COUNT || !MAP[t].id) return "-";
    return MAP[t].id;
}

const char *attack_technique_name(alert_type_t t) {
    if ((int)t < 0 || t >= ALERT_TYPE_COUNT || !MAP[t].name) return "";
    return MAP[t].name;
}
