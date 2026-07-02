# TLS  `[t]`

ClientHello log: SNI hostname, TLS version, and JA3 fingerprint for
every encrypted-traffic handshake on TCP/443.

## Protocol

TLS (Transport Layer Security, [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)
for 1.3, [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246) for 1.2)
encrypts the rest of the conversation but the first frame (ClientHello)
is plaintext. Sloth pulls out:

- Server name from the SNI extension (the hostname the client wanted).
- Negotiated version — `legacy_version` field plus the
  `supported_versions` extension. TLS 1.3 hides itself behind `1.2` in
  the legacy field, so sloth checks both.
- Cipher suites, extensions, supported groups, EC point formats — fed
  into [JA3](https://github.com/salesforce/ja3): a stable MD5 hash of
  the client's negotiation parameters.

## What sloth captures

Per entry: src, dst, host (SNI), version (`TLS 1.3` / `1.2` / `1.1` /
`1.0` / unknown), the 32-char hex JA3, and the
[JA4](https://github.com/FoxIO-LLC/ja4) client fingerprint. GREASE values
(RFC 8701) are filtered out of both fingerprints so they stay stable
across browser restarts.

JA4 is the modern successor to JA3: it sorts the cipher and extension
lists (so it survives the extension-order randomisation Chrome/Firefox
now do), and folds in the SNI-present flag, cipher/extension counts, ALPN
and signature algorithms. Format `a_b_c`, e.g. `t13d1516h2_8daaf6152771_e5627efa2ab1`:

- `a` — `t` (TLS/TCP), TLS version (`13`), SNI present (`d`) or not (`i`),
  cipher count, extension count, first ALPN (`h2`).
- `b` — SHA-256 (first 12 hex) of the sorted cipher list.
- `c` — SHA-256 (first 12 hex) of the sorted extensions + signature algorithms.

The JSONL log emits the full JA4 (`"ja4"` key) for lookup against public
JA4 databases; the view shows the human-readable `a` part (`JA4-a`).

## View

```
 ── TLS connections  /443/ ───────────────────────────────────────────
 Time      Src              Host (SNI)           Ver       JA3           JA4-a        Dst
 19:42:01  192.168.1.5      google.com           TLS 1.3   deadbeefcafe  t13d1516h2   142.250.80.46
 19:42:02  192.168.1.5      api.github.com       TLS 1.3   771,4865-486… t13d1517h2   140.82.121.6
 19:42:03  10.0.0.5         (no SNI)             TLS 1.2   e7d705a3286e  t12i1008     93.184.216.34
                            ^                    ^         ^             ^
                            brand-coloured      bright     12-char JA3   JA4_a prefix
                            (google, github)               MD5 prefix    (full JA4 in JSONL)
```

## What's normal

- Modern browsers and apps use TLS 1.3 almost exclusively. ~95% of
  traffic should show `TLS 1.3`.
- SNI is usually populated (eSNI / ECH is rare today).
- JA3 hashes for a given browser version are stable. The big browsers
  have well-known public fingerprints.

## What's suspicious

- **No SNI** on outbound 443: most apps include SNI; the few that don't
  are usually doing something deliberately privacy-preserving (or
  hiding). Worth a closer look on a client that normally browses.
- **TLS 1.0 / 1.1**: deprecated 2020. Either an old IoT gadget or an
  attacker trying to negotiate weak crypto. Renders in heat-orange.
- **JA3 mismatch**: the JA3 doesn't match what the host's User-Agent
  claims to be. Classic implant signature — malware often uses a
  custom TLS library whose JA3 doesn't match Chrome/Firefox even when
  the UA says it's a browser.
- **Threat-intel domain in SNI**: triggers `ALERT_THREAT_DOMAIN` CRIT.
- **Mass-flush of clienthellos** to many distinct SNIs in seconds:
  scanning behaviour, or browser cache rebuild.

## See also

- JA3/JA4 implementation: [`src/tls_log.c`](../../src/tls_log.c) — wraps
  the embedded MD5 in [`src/md5.c`](../../src/md5.c) (JA3) and SHA-256 in
  [`src/sha256.c`](../../src/sha256.c) (JA4), verified against RFC 1321,
  NIST, and FoxIO JA4 reference vectors.
- Catalogues of common fingerprints:
  [salesforce/ja3](https://github.com/salesforce/ja3),
  [FoxIO-LLC/ja4](https://github.com/FoxIO-LLC/ja4).
- ssllabs.com → "Client" / "Server" for the version landscape.
