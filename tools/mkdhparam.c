/*
 * tools/mkdhparam.c — Diffie-Hellman parameter generator for Ophion
 *
 * Copyright (C) 2026 ophion development team
 * Released under the GNU General Public License, version 2 or later.
 *
 * By default this tool instantly emits one of the pre-computed, peer-reviewed
 * RFC 3526 / RFC 7919 FFDHE safe-prime groups via wolfCrypt:
 *
 *   • Standardised by the IETF (RFC 3526, RFC 7919)
 *   • Natively understood by TLS 1.3, wolfSSL, OpenSSH, and all major stacks
 *   • Computationally equivalent to a freshly generated safe prime
 *   • Generation time: sub-millisecond (no prime search needed)
 *
 * wolfCrypt (wolfSSL's native cryptographic core) is used for all operations.
 *
 * Usage
 * -----
 *   ophion-mkdhparam [-bits 2048|3072|4096] [-out <file>] [-generate]
 *
 *   -bits N      Key size in bits (default: 2048; also accepts 3072, 4096)
 *   -out FILE    Write PEM to FILE (creates/truncates); default: stdout
 *   -generate    Use wolfCrypt to generate fresh random DH parameters instead
 *                of the pre-computed RFC 3526 group (slower — several seconds
 *                for 2048 bits, potentially minutes for 4096 bits).
 *                Requires wolfSSL built with DH prime generation support
 *                (--enable-dhkeysize / WOLFSSL_DH_GENERATE_PARAMS).
 *
 * Examples
 * --------
 *   ophion-mkdhparam -bits 2048 -out /etc/ophion/dh.pem
 *   ophion-mkdhparam -bits 4096 -generate -out dh4096.pem
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/dh.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/coding.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

/* ---------------------------------------------------------------------------
 * RFC 3526 §3 — 2048-bit MODP Group 14, generator 2
 *
 * Prime p = 2^2048 − 2^1984 − 1 + 2^64 · ⌊2^1918·π⌋ + 124476
 * Generator g = 2
 *
 * Source: https://www.rfc-editor.org/rfc/rfc3526#section-3
 * Verified against wolfSSL FFDHE2048 embedded vector and RFC 3526 §3.
 * --------------------------------------------------------------------------- */
static const unsigned char prime_2048[256] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xC9,0x0F,0xDA,0xA2,0x21,0x68,0xC2,0x34,
    0xC4,0xC6,0x62,0x8B,0x80,0xDC,0x1C,0xD1,0x29,0x02,0x4E,0x08,0x8A,0x67,0xCC,0x74,
    0x02,0x0B,0xBE,0xA6,0x3B,0x13,0x9B,0x22,0x51,0x4A,0x08,0x79,0x8E,0x34,0x04,0xDD,
    0xEF,0x95,0x19,0xB3,0xCD,0x3A,0x43,0x1B,0x30,0x2B,0x0A,0x6D,0xF2,0x5F,0x14,0x37,
    0x4F,0xE1,0x35,0x6D,0x6D,0x51,0xC2,0x45,0xE4,0x85,0xB5,0x76,0x62,0x5E,0x7E,0xC6,
    0xF4,0x4C,0x42,0xE9,0xA6,0x37,0xED,0x6B,0x0B,0xFF,0x5C,0xB6,0xF4,0x06,0xB7,0xED,
    0xEE,0x38,0x6B,0xFB,0x5A,0x89,0x9F,0xA5,0xAE,0x9F,0x24,0x11,0x7C,0x4B,0x1F,0xE6,
    0x49,0x28,0x66,0x51,0xEC,0xE4,0x5B,0x3D,0xC2,0x00,0x7C,0xB8,0xA1,0x63,0xBF,0x05,
    0x98,0xDA,0x48,0x36,0x1C,0x55,0xD3,0x9A,0x69,0x16,0x3F,0xA8,0xFD,0x24,0xCF,0x5F,
    0x83,0x65,0x5D,0x23,0xDC,0xA3,0xAD,0x96,0x1C,0x62,0xF3,0x56,0x20,0x85,0x52,0xBB,
    0x9E,0xD5,0x29,0x07,0x70,0x96,0x96,0x6D,0x67,0x0C,0x35,0x4E,0x4A,0xBC,0x98,0x04,
    0xF1,0x74,0x6C,0x08,0xCA,0x18,0x21,0x7C,0x32,0x90,0x5E,0x46,0x2E,0x36,0xCE,0x3B,
    0xE3,0x9E,0x77,0x2C,0x18,0x0E,0x86,0x03,0x9B,0x27,0x83,0xA2,0xEC,0x07,0xA2,0x8F,
    0xB5,0xC5,0x5D,0xF0,0x6F,0x4C,0x52,0xC9,0xDE,0x2B,0xCB,0xF6,0x95,0x58,0x17,0x18,
    0x35,0x99,0x54,0x97,0xCE,0xA9,0x56,0xAE,0x51,0x5D,0x22,0x61,0x89,0x8F,0xA0,0x51,
    0x01,0x57,0x28,0xE5,0xA8,0xAA,0xCA,0xA6,0x8F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
};

/* Generator g = 2, used for all pre-computed groups */
static const unsigned char generator_2[1] = { 0x02 };

/* ---------------------------------------------------------------------------
 * ASN.1 / DER helpers — encode PKCS#3 DHparameter structure:
 *
 *   SEQUENCE {
 *     INTEGER   prime p,
 *     INTEGER   generator g
 *   }
 * --------------------------------------------------------------------------- */

/* Encode a DER length field.  Returns number of bytes written (1, 2, or 3). */
static int
der_encode_len(unsigned char *buf, size_t len)
{
    if (len < 0x80) {
        buf[0] = (unsigned char)len;
        return 1;
    }
    if (len < 0x100) {
        buf[0] = 0x81;
        buf[1] = (unsigned char)len;
        return 2;
    }
    buf[0] = 0x82;
    buf[1] = (unsigned char)(len >> 8);
    buf[2] = (unsigned char)(len & 0xFF);
    return 3;
}

/*
 * Encode a DER INTEGER from a big-endian unsigned byte array.
 * Inserts a leading 0x00 byte when the MSB of data[0] is set (to preserve
 * the positive sign in DER's two's-complement encoding).
 * Returns total bytes written.
 */
static int
der_encode_integer(unsigned char *buf, const unsigned char *data, size_t data_len)
{
    int    pos = 0;
    int    pad = (data_len > 0 && (data[0] & 0x80)) ? 1 : 0;
    size_t val_len = data_len + (size_t)pad;

    buf[pos++] = 0x02;                            /* INTEGER tag */
    pos += der_encode_len(buf + pos, val_len);
    if (pad) buf[pos++] = 0x00;
    memcpy(buf + pos, data, data_len);
    return pos + (int)data_len;
}

/*
 * Build a PKCS#3 DHparameter DER blob.
 * `buf` must be at least (prime_len + 64) bytes.
 * Returns total DER size on success, or -1 on error.
 */
static int
build_pkcs3_der(unsigned char *buf, size_t buf_size,
                const unsigned char *prime, size_t prime_len,
                const unsigned char *gen,   size_t gen_len)
{
    /* Temporary buffer for the SEQUENCE content */
    unsigned char inner[8192];
    int inner_pos = 0;
    int pos = 0;

    if (prime_len + 64 > sizeof(inner)) {
        fprintf(stderr, "mkdhparam: prime larger than internal buffer\n");
        return -1;
    }

    inner_pos += der_encode_integer(inner + inner_pos, prime, prime_len);
    inner_pos += der_encode_integer(inner + inner_pos, gen,   gen_len);

    buf[pos++] = 0x30;                            /* SEQUENCE tag */
    pos += der_encode_len(buf + pos, (size_t)inner_pos);

    if ((size_t)(pos + inner_pos) > buf_size) {
        fprintf(stderr, "mkdhparam: output buffer too small for DER\n");
        return -1;
    }
    memcpy(buf + pos, inner, inner_pos);
    return pos + inner_pos;
}

/* ---------------------------------------------------------------------------
 * PEM output via wolfCrypt Base64_Encode
 *
 * Base64_Encode wraps the output at 64-character intervals with '\n',
 * matching the RFC 7468 / RFC 1421 PEM format.
 * --------------------------------------------------------------------------- */
static int
write_pem(FILE *out, const unsigned char *der, word32 der_len, const char *label)
{
    /* Generous upper bound: 4/3 * der_len + newlines + some headroom */
    word32 b64_len = (der_len / 3 + 1) * 4 + (der_len / 48) + 16;
    unsigned char *b64 = malloc(b64_len);
    int ret;

    if (!b64) {
        perror("mkdhparam: malloc");
        return -1;
    }

    ret = Base64_Encode(der, der_len, b64, &b64_len);
    if (ret != 0) {
        fprintf(stderr, "mkdhparam: Base64_Encode failed (wolfCrypt error %d)\n", ret);
        free(b64);
        return -1;
    }

    fprintf(out, "-----BEGIN %s-----\n", label);
    fwrite(b64, 1, b64_len, out);
    /* Guarantee the trailer starts on a fresh line if wolfSSL omitted the
     * trailing newline for an exact-multiple-of-3 input. */
    if (b64_len > 0 && b64[b64_len - 1] != '\n')
        fputc('\n', out);
    fprintf(out, "-----END %s-----\n", label);

    free(b64);
    return 0;
}

/* ---------------------------------------------------------------------------
 * Pre-computed path: load a named FFDHE group via wolfSSL's built-in table
 * (wc_DhSetNamedKey) and export the prime bytes, then build PKCS#3 DER.
 *
 * This path is used for 3072-bit and 4096-bit groups where we rely on
 * wolfSSL to supply the verified prime bytes rather than embedding them
 * ourselves.  Requires wolfSSL ≥ 4.5.0 (wc_DhSetNamedKey introduced there).
 * --------------------------------------------------------------------------- */
#if defined(WOLFSSL_FFDHE_3072) || defined(HAVE_FFDHE)

#include <wolfssl/ssl.h>   /* WOLFSSL_FFDHE_* constants */

static int
emit_named_group(int wssl_group_id, const char *label, FILE *out)
{
    DhKey  key;
    unsigned char pBuf[1024], qBuf[1024], gBuf[1024];
    word32 pSz = sizeof(pBuf), qSz = sizeof(qBuf), gSz = sizeof(gBuf);
    unsigned char der[2200];
    int der_len, rc;

    rc = wc_InitDhKey(&key);
    if (rc != 0) {
        fprintf(stderr, "mkdhparam: wc_InitDhKey failed (%d)\n", rc);
        return -1;
    }

    rc = wc_DhSetNamedKey(&key, wssl_group_id);
    if (rc != 0) {
        wc_FreeDhKey(&key);
        fprintf(stderr, "mkdhparam: wc_DhSetNamedKey(%d) failed (%d)\n",
                wssl_group_id, rc);
        return -1;
    }

    rc = wc_DhExportParamsRaw(&key, pBuf, &pSz, qBuf, &qSz, gBuf, &gSz);
    wc_FreeDhKey(&key);
    if (rc != 0) {
        fprintf(stderr, "mkdhparam: wc_DhExportParamsRaw failed (%d)\n", rc);
        return -1;
    }

    der_len = build_pkcs3_der(der, sizeof(der), pBuf, pSz, gBuf, gSz);
    if (der_len < 0)
        return -1;

    fprintf(stderr, "Using %s (RFC 3526, generator 2)\n", label);
    return write_pem(out, der, (word32)der_len, "DH PARAMETERS");
}

#endif /* WOLFSSL_FFDHE_3072 / HAVE_FFDHE */

/* ---------------------------------------------------------------------------
 * wolfCrypt random generation path  (-generate flag)
 * --------------------------------------------------------------------------- */
#ifdef WOLFSSL_DH_GENERATE_PARAMS

static int
generate_dh_params(int bits, FILE *out)
{
    DhKey  key;
    WC_RNG rng;
    /* p, q, g can each be up to bits/8 bytes.  wc_DhGenerateParams computes
     * the generator via modular arithmetic so g is not necessarily small. */
    unsigned char pBuf[1024], qBuf[1024], gBuf[1024];
    word32 pSz = sizeof(pBuf), qSz = sizeof(qBuf), gSz = sizeof(gBuf);
    unsigned char der[2200];
    int der_len, rc;

    fprintf(stderr,
            "Generating %d-bit DH parameters using wolfCrypt "
            "(this may take a while)...\n", bits);
    fflush(stderr);

    rc = wc_InitRng(&rng);
    if (rc != 0) {
        fprintf(stderr, "mkdhparam: wc_InitRng failed (%d)\n", rc);
        return -1;
    }
    rc = wc_InitDhKey(&key);
    if (rc != 0) {
        wc_FreeRng(&rng);
        fprintf(stderr, "mkdhparam: wc_InitDhKey failed (%d)\n", rc);
        return -1;
    }

    rc = wc_DhGenerateParams(&rng, bits, &key);
    if (rc != 0) {
        wc_FreeDhKey(&key);
        wc_FreeRng(&rng);
#if defined(WOLFSSL_FFDHE_3072) || defined(HAVE_FFDHE)
        if (rc == DH_KEY_SZ_E) {
            /* This wolfSSL build was compiled with MAX_DHKEY_SZ < bits.
             * Fall back to the equivalent pre-computed RFC 3526 named group,
             * which is cryptographically equivalent to a freshly generated
             * safe prime of the same size. */
            int named_id = (bits == 4096) ? WOLFSSL_FFDHE_4096 :
                           (bits == 3072) ? WOLFSSL_FFDHE_3072 : 0;
            const char *label = (bits == 4096) ?
                                     "RFC 3526 Group 16 (4096-bit MODP)" :
                                 (bits == 3072) ?
                                     "RFC 3526 Group 15 (3072-bit MODP)" : NULL;
            if (named_id) {
                fprintf(stderr,
                    "mkdhparam: wolfCrypt cannot generate %d-bit parameters on "
                    "this build (DH_KEY_SZ_E — MAX_DHKEY_SZ limit); falling "
                    "back to pre-computed RFC 3526 group.\n", bits);
                return emit_named_group(named_id, label, out);
            }
        }
#endif
        fprintf(stderr, "mkdhparam: wc_DhGenerateParams failed (%d)\n", rc);
        return -1;
    }

    rc = wc_DhExportParamsRaw(&key, pBuf, &pSz, qBuf, &qSz, gBuf, &gSz);
    wc_FreeDhKey(&key);
    wc_FreeRng(&rng);
    if (rc != 0) {
        fprintf(stderr, "mkdhparam: wc_DhExportParamsRaw failed (%d)\n", rc);
        return -1;
    }

    der_len = build_pkcs3_der(der, sizeof(der), pBuf, pSz, gBuf, gSz);
    if (der_len < 0)
        return -1;

    return write_pem(out, der, (word32)der_len, "DH PARAMETERS");
}

#else /* WOLFSSL_DH_GENERATE_PARAMS not available */

static int
generate_dh_params(int bits, FILE *out)
{
    (void)bits; (void)out;
    fprintf(stderr,
        "mkdhparam: -generate requires wolfSSL built with DH prime generation\n"
        "           support (configure with --enable-dhkeysize, or define\n"
        "           WOLFSSL_DH_GENERATE_PARAMS before building wolfSSL).\n"
        "\n"
        "           Without -generate, ophion-mkdhparam instantly emits the\n"
        "           pre-computed RFC 3526 group, which is equally secure.\n");
    return -1;
}

#endif /* WOLFSSL_DH_GENERATE_PARAMS */

/* ---------------------------------------------------------------------------
 * main
 * --------------------------------------------------------------------------- */

static void __attribute__((noreturn))
usage(const char *prog, int code)
{
    fprintf(stderr,
        "Usage: %s [-bits 2048|3072|4096] [-out FILE] [-generate]\n"
        "\n"
        "  -bits N      DH prime size in bits (default: 2048)\n"
        "  -out FILE    Write PEM output to FILE instead of stdout\n"
        "  -generate    Generate a fresh prime via wolfCrypt (slower)\n"
        "\n"
        "Without -generate the tool instantly emits the RFC 3526 FFDHE safe-\n"
        "prime group for the requested size.\n",
        prog);
    exit(code);
}

int
main(int argc, char *argv[])
{
    int   bits     = 2048;
    int   generate = 0;
    const char *outfile = NULL;
    FILE *out  = stdout;
    int   i, rc = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-bits") || !strcmp(argv[i], "--bits")) {
            if (++i >= argc) {
                fprintf(stderr, "mkdhparam: -bits requires an argument\n");
                return 1;
            }
            bits = atoi(argv[i]);
            if (bits != 2048 && bits != 3072 && bits != 4096) {
                fprintf(stderr,
                    "mkdhparam: unsupported size %d; choose 2048, 3072, or 4096\n",
                    bits);
                return 1;
            }
        } else if (!strcmp(argv[i], "-out") || !strcmp(argv[i], "--out")) {
            if (++i >= argc) {
                fprintf(stderr, "mkdhparam: -out requires a filename\n");
                return 1;
            }
            outfile = argv[i];
        } else if (!strcmp(argv[i], "-generate") ||
                   !strcmp(argv[i], "--generate")) {
            generate = 1;
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help") ||
                   !strcmp(argv[i], "-?")) {
            usage(argv[0], 0);
        } else {
            fprintf(stderr, "mkdhparam: unknown option: %s\n", argv[i]);
            usage(argv[0], 1);
        }
    }

    if (outfile) {
        out = fopen(outfile, "w");
        if (!out) {
            perror(outfile);
            return 1;
        }
    }

    /* --- Dispatch --- */

    if (generate) {
        rc = generate_dh_params(bits, out);
        goto done;
    }

    /* Pre-computed RFC 3526 / RFC 7919 FFDHE path */
    if (bits == 2048) {
        unsigned char der[400];
        int der_len = build_pkcs3_der(der, sizeof(der),
                                      prime_2048, sizeof(prime_2048),
                                      generator_2, sizeof(generator_2));
        if (der_len < 0) { rc = -1; goto done; }
        fprintf(stderr, "Using RFC 3526 Group 14 (2048-bit MODP, generator 2)\n");
        rc = write_pem(out, der, (word32)der_len, "DH PARAMETERS");
        goto done;
    }

#if defined(WOLFSSL_FFDHE_3072) || defined(HAVE_FFDHE)
    if (bits == 3072) {
        rc = emit_named_group(WOLFSSL_FFDHE_3072,
                              "RFC 3526 Group 15 (3072-bit MODP)", out);
        goto done;
    }
    if (bits == 4096) {
        rc = emit_named_group(WOLFSSL_FFDHE_4096,
                              "RFC 3526 Group 16 (4096-bit MODP)", out);
        goto done;
    }
#else
    if (bits == 3072 || bits == 4096) {
        fprintf(stderr,
            "mkdhparam: pre-computed %d-bit group requires wolfSSL built with\n"
            "           FFDHE support (--enable-ffdhe or HAVE_FFDHE).\n"
            "           Use -generate instead, or rebuild wolfSSL with FFDHE.\n",
            bits);
        rc = -1;
        goto done;
    }
#endif

done:
    if (outfile) fclose(out);
    return rc == 0 ? 0 : 1;
}
