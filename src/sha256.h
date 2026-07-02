#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

/* Minimal SHA-256 (FIPS 180-4). Used for JA4 fingerprint hashing only —
 * not for any security-sensitive purpose. Mirrors the md5.c API. */

typedef struct {
    uint32_t state[8];
    uint64_t count;      /* number of bytes hashed */
    uint8_t  buffer[64];
} sha256_ctx_t;

void sha256_init  (sha256_ctx_t *ctx);
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void sha256_final (sha256_ctx_t *ctx, uint8_t digest[32]);

/* Convenience: compute hex digest (lowercase, 64 chars + NUL). */
void sha256_hex(const uint8_t *data, size_t len, char out[65]);

#endif /* SHA256_H */
