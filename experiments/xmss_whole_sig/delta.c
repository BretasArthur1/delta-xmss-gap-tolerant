/* Whole-signature cost of the prefix delta inside the XMSS reference code.
 *
 * Signs with the leaves of an XMSS-SHA2_10_256 key in order, then verifies each
 * signature two ways and times both:
 *
 *   standard: xmss_sign_open on the signature as the reference code made it.
 *   ours:     the receiver gets the signature with only the first d-1 path
 *             nodes, rebuilds the full signature from its state, runs the
 *             same xmss_sign_open, and replaces its state.
 *
 * Needs record_anc.patch applied to xmss_commons.c, so that verification
 * hands back the nodes it computes. Output is CSV, one row per signature.
 * Build and run with run.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <x86intrin.h>

#include "../params.h"
#include "../xmss.h"

#define MLEN 32
#define REPS 15        /* whole verifications per signature and mode */
#define REBUILDS 2000  /* path rebuilds per signature */

extern unsigned char *xmss_record_anc;

static double now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}

static int cmp(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median(double *v, int n)
{
    qsort(v, n, sizeof *v, cmp);
    return v[n / 2];
}

/* The path of the new leaf from the first d-1 nodes of it, the node the
   receiver computed at level d-1, and the top of the path it kept. */
static void rebuild(unsigned char *path, const unsigned char *delta, unsigned d,
                    const unsigned char *st_path, const unsigned char *st_anc,
                    unsigned h, unsigned n)
{
    memcpy(path, delta, (d - 1) * n);
    memcpy(path + (d - 1) * n, st_anc + (d - 1) * n, n);
    memcpy(path + d * n, st_path + d * n, (h - d) * n);
}

int main(void)
{
    xmss_params p;
    uint32_t oid;
    xmss_str_to_oid(&oid, "XMSS-SHA2_10_256");
    xmss_parse_oid(&p, oid);

    const unsigned h = p.tree_height, n = p.n;
    /* The reference code wipes the key before it signs with the last leaf,
       so that signature never verifies. We use every leaf but that one. */
    const unsigned sigs = (1u << h) - 1;
    const unsigned long long smlen = p.sig_bytes + MLEN;
    const unsigned auth = p.sig_bytes - h * n; /* offset of the path */

    unsigned char pk[XMSS_OID_LEN + p.pk_bytes];
    unsigned char sk[XMSS_OID_LEN + p.sk_bytes];
    unsigned char m[MLEN] = "gap-tolerant delta, whole sig";
    unsigned char *sm = malloc((size_t)sigs * smlen);
    unsigned char *out = malloc(smlen), *mout = malloc(smlen);
    unsigned char st_path[h * n], st_anc[h * n], new_anc[h * n], scratch[h * n];
    unsigned long long len;

    xmss_keypair(pk, sk, oid);
    for (unsigned i = 0; i < sigs; i++) {
        if (xmss_sign(sk, sm + i * smlen, &len, m, MLEN) || len != smlen) {
            return 1;
        }
    }

    /* The first signature arrives with its full path. */
    xmss_record_anc = st_anc;
    if (xmss_sign_open(mout, &len, sm, smlen, pk)) {
        return 1;
    }
    xmss_record_anc = 0;
    memcpy(st_path, sm + auth, h * n);

    printf("idx,delta_nodes,std_ticks,ours_ticks,std_ns,ours_ns,rebuild_ticks,rebuild_ns\n");
    for (unsigned b = 1; b < sigs; b++) {
        const unsigned char *s = sm + b * smlen;
        const unsigned d = 32 - __builtin_clz((b - 1) ^ b);
        double st[REPS], ot[REPS], sn[REPS], on[REPS];

        for (int r = 0; r < REPS; r++) {
            double t = now_ns();
            uint64_t c = __rdtsc();
            int bad = xmss_sign_open(mout, &len, s, smlen, pk);
            st[r] = (double)(__rdtsc() - c);
            sn[r] = now_ns() - t;

            t = now_ns();
            c = __rdtsc();
            memcpy(out, s, auth);
            rebuild(out + auth, s + auth, d, st_path, st_anc, h, n);
            memcpy(out + p.sig_bytes, s + p.sig_bytes, MLEN);
            xmss_record_anc = new_anc;
            bad |= xmss_sign_open(mout, &len, out, smlen, pk);
            xmss_record_anc = 0;
            memcpy(scratch, out + auth, h * n); /* the state replacement */
            ot[r] = (double)(__rdtsc() - c);
            on[r] = now_ns() - t;

            if (bad || memcmp(out, s, smlen)) {
                fprintf(stderr, "signature %u did not verify or rebuild\n", b);
                return 1;
            }
        }

        double t = now_ns();
        uint64_t c = __rdtsc();
        for (int r = 0; r < REBUILDS; r++) {
            rebuild(scratch, s + auth, d, st_path, st_anc, h, n);
            __asm__ volatile("" : : "r"(scratch) : "memory");
        }
        double rt = (double)(__rdtsc() - c) / REBUILDS, rn = (now_ns() - t) / REBUILDS;

        printf("%u,%u,%.0f,%.0f,%.0f,%.0f,%.1f,%.1f\n", b, d - 1,
               median(st, REPS), median(ot, REPS), median(sn, REPS), median(on, REPS), rt, rn);

        memcpy(st_path, s + auth, h * n);
        memcpy(st_anc, new_anc, h * n);
    }
    return 0;
}
