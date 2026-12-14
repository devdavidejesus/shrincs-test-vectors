/* Driver for a C implementation of SHRINCS verification with the interface of
 * src/shrincs.h in 21Fruits/shrincs-c:
 *   int shrincs_verify(msg, msglen, sig, siglen, ctx, ctxlen, pubkey[SHRINCS_PUBKEY_BYTES])
 * which returns 1 for a valid signature and 0 otherwise.
 * Reads the lines written by ximpl/flatten_verify.py from stdin
 * ("id<TAB>pubkey<TAB>msg<TAB>ctx<TAB>sig<TAB>expected", hex fields, possibly empty)
 * and prints one line per case: "OK|MISMATCH<TAB>id<TAB>expected<TAB>got",
 * "SKIP<TAB>id<TAB>key length N" or "MALFORMED<TAB>id". The exit status is 0
 * only if at least one case was verified and no case is a MISMATCH or MALFORMED,
 * and the whole input was read. An empty message or context is passed as NULL
 * with length 0, which the interface allows.
 *
 * The interface takes a key of exactly 48 bytes, so a case whose key has another
 * length cannot be passed to it; such a case is reported as SKIP (a caller must
 * reject that key itself), and ci/check.sh checks which cases are skipped. A valid
 * case with such a key is reported as
 * "MISMATCH<TAB>id<TAB>1<TAB>0<TAB>valid case with a key of length N".
 *
 * A valid case that verifies must also pass the derived checks of
 * ximpl/cxx/verify_tsv.cpp that this interface allows: its size range, and the
 * rejection of changed signatures, keys, messages and contexts. Two are left out:
 * SignatureSize(indicator), which has no counterpart in this interface, and the
 * shortened key, which cannot be passed through it. A failure is reported as
 * "MISMATCH<TAB>id<TAB>1<TAB>1<TAB>check". */
#include "shrincs.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *p;
    size_t n;
} bytes;

static int nib(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes the hex string s[0..len) into out, allocated with exactly len / 2 bytes (one byte
 * if empty), so that the sanitizers see a read past the end of an input. */
static int from_hex(const char *s, size_t len, bytes *out)
{
    size_t i;
    if (len % 2) return 0;
    out->n = len / 2;
    out->p = malloc(out->n ? out->n : 1);
    if (!out->p) return 0;
    for (i = 0; i < out->n; i++) {
        int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out->p[i] = (uint8_t)(hi << 4 | lo);
    }
    return 1;
}

/* Reads one line of any length; returns NULL at the end of the input. */
static char *read_line(FILE *f)
{
    size_t cap = 4096, len = 0;
    int c;
    char *buf = malloc(cap);
    if (!buf) return NULL;
    while ((c = fgetc(f)) != EOF && c != '\n') {
        if (len + 1 >= cap) {
            char *b = realloc(buf, cap *= 2);
            if (!b) { free(buf); return NULL; }
            buf = b;
        }
        buf[len++] = (char)c;
    }
    if (c == EOF && len == 0) { free(buf); return NULL; }
    buf[len] = '\0';
    return buf;
}

static int verify(const bytes *msg, const uint8_t *sig, size_t siglen, const bytes *ctx, const uint8_t *pk)
{
    return shrincs_verify(msg->n ? msg->p : NULL, msg->n, sig, siglen, ctx->n ? ctx->p : NULL, ctx->n, pk);
}

/* The derived checks for a valid case; returns the name of the first that fails, or NULL. */
static const char *derived_checks(const bytes *msg, const bytes *sig, const bytes *ctx, const uint8_t *pk,
                                  char *why, size_t whylen)
{
    size_t pos, step, k;
    const size_t cuts[4] = {1, 16, sig->n - 1, sig->n};
    uint8_t *bad;
    uint8_t badpk[SHRINCS_PUBKEY_BYTES];
    bytes other;
    const char *res = NULL;
    if (!(sig->n == SHRINCS_SL_SIG_BYTES || (sig->n >= SHRINCS_SF_SIG_BYTES_MIN && sig->n <= SHRINCS_SF_SIG_BYTES_MAX))) {
        return "signature size out of range";
    }
    bad = malloc(sig->n);
    if (!bad) return "out of memory";
    step = sig->n == SHRINCS_SL_SIG_BYTES ? 97 : 7;
    for (pos = 0; pos < sig->n; pos += (pos < 32 ? 1 : step)) {
        memcpy(bad, sig->p, sig->n);
        bad[pos] ^= (uint8_t)(1u << (pos % 8));
        if (verify(msg, bad, sig->n, ctx, pk)) {
            snprintf(why, whylen, "signature byte %lu flipped", (unsigned long)pos);
            res = why;
            goto done;
        }
    }
    for (pos = 0; pos < SHRINCS_PUBKEY_BYTES; pos++) {
        memcpy(badpk, pk, SHRINCS_PUBKEY_BYTES);
        badpk[pos] ^= 0x80;
        if (verify(msg, sig->p, sig->n, ctx, badpk)) {
            snprintf(why, whylen, "pubkey byte %lu flipped", (unsigned long)pos);
            res = why;
            goto done;
        }
    }
    for (k = 0; k < 4; k++) {
        if (verify(msg, sig->p, sig->n - cuts[k], ctx, pk)) {
            snprintf(why, whylen, "signature shortened by %lu", (unsigned long)cuts[k]);
            res = why;
            goto done;
        }
    }
    for (k = 1; k <= 16; k += 15) {
        other.n = sig->n + k;
        other.p = calloc(other.n, 1);
        if (!other.p) { res = "out of memory"; goto done; }
        memcpy(other.p, sig->p, sig->n);
        if (verify(msg, other.p, other.n, ctx, pk)) res = k == 1 ? "signature extended by 1" : "signature extended by 16";
        free(other.p);
        if (res) goto done;
    }
    other.n = msg->n + 1;
    other.p = calloc(other.n, 1);
    if (!other.p) { res = "out of memory"; goto done; }
    if (msg->n) memcpy(other.p, msg->p, msg->n);
    if (verify(&other, sig->p, sig->n, ctx, pk)) res = "message extended";
    free(other.p);
    if (res) goto done;
    other.n = ctx->n < SHRINCS_CTX_BYTES_MAX ? ctx->n + 1 : ctx->n;
    other.p = calloc(other.n, 1);
    if (!other.p) { res = "out of memory"; goto done; }
    if (ctx->n) memcpy(other.p, ctx->p, ctx->n);
    if (ctx->n == SHRINCS_CTX_BYTES_MAX) other.p[other.n - 1] ^= 1;
    if (verify(msg, sig->p, sig->n, &other, pk)) res = "context changed";
    free(other.p);
done:
    free(bad);
    return res;
}

int main(void)
{
    unsigned long total = 0, mismatches = 0, malformed = 0, derived = 0, skipped = 0;
    char *line, why[64];
    while ((line = read_line(stdin)) != NULL) {
        char *f[6];
        size_t nf = 0;
        char *p = line;
        bytes pk = {NULL, 0}, msg = {NULL, 0}, ctx = {NULL, 0}, sig = {NULL, 0};
        if (*line == '\0') { free(line); continue; }
        f[nf++] = p;
        while (*p) {
            if (*p == '\t') {
                *p = '\0';
                if (nf == 6) { nf = 7; break; }
                f[nf++] = p + 1;
            }
            p++;
        }
        if (nf != 6 || !from_hex(f[1], strlen(f[1]), &pk) ||
            !from_hex(f[2], strlen(f[2]), &msg) || !from_hex(f[3], strlen(f[3]), &ctx) ||
            !from_hex(f[4], strlen(f[4]), &sig) ||
            (strcmp(f[5], "0") != 0 && strcmp(f[5], "1") != 0)) {
            malformed++;
            printf("MALFORMED\t%s\n", f[0]);
        } else if (pk.n != SHRINCS_PUBKEY_BYTES) {
            if (strcmp(f[5], "1") == 0) {
                mismatches++;
                printf("MISMATCH\t%s\t1\t0\tvalid case with a key of length %lu\n", f[0], (unsigned long)pk.n);
            } else {
                skipped++;
                printf("SKIP\t%s\tkey length %lu\n", f[0], (unsigned long)pk.n);
            }
        } else {
            const int expected = strcmp(f[5], "1") == 0;
            const int got = verify(&msg, sig.p, sig.n, &ctx, pk.p) == 1;
            total++;
            if (got != expected) {
                mismatches++;
                printf("MISMATCH\t%s\t%d\t%d\n", f[0], expected, got);
            } else {
                const char *failed = NULL;
                if (expected) {
                    derived++;
                    failed = derived_checks(&msg, &sig, &ctx, pk.p, why, sizeof why);
                }
                if (failed) {
                    mismatches++;
                    printf("MISMATCH\t%s\t1\t1\t%s\n", f[0], failed);
                } else {
                    printf("OK\t%s\t%d\t%d\n", f[0], expected, got);
                }
            }
        }
        free(pk.p); free(msg.p); free(ctx.p); free(sig.p);
        free(line);
    }
    if (ferror(stdin) || !feof(stdin)) {
        fprintf(stderr, "error: the input could not be read to the end\n");
        return 1;
    }
    fprintf(stderr, "%lu cases (%lu valid with derived checks), %lu skipped, %lu mismatches, %lu malformed\n",
            total, derived, skipped, mismatches, malformed);
    return (mismatches == 0 && malformed == 0 && total > 0) ? 0 : 1;
}
