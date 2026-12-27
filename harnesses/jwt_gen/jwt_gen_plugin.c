/*
 * Compact Bytecode-to-JWT Generator Plugin (`libjwt_gen.so`) for fuzzkit-libafl.
 *
 * Implements the shared `gen_render` C ABI loaded via `dlopen` by
 * `BytecodePluginMutator` in `engine/libafl/src/plugins.rs`:
 *
 *   size_t gen_render(const uint8_t *bc, size_t bc_len,
 *                     uint8_t *out, size_t max_out);
 *
 * Direct, self-contained C port of `harnesses/jwt_gen/jwt_gen.rb` +
 * `harnesses/jwt/test_keys.rb`: synthesizes cryptographically signed HS256 and
 * RS256 JWTs, signed claims pairs, x5c-chained JWTs, nested JWTs, RS256->HS256
 * algorithm-confusion probes, and JWK/JWKS JSON objects using the exact
 * deterministic throwaway test keys shared with `harnesses/jwt/harness.rb`.
 * Zero external library dependencies (embedded SHA-256, HMAC-SHA256, and
 * 1024-bit RSA-PKCS1v15-SHA256 signing).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
} out_buf_t;

static inline void buf_putc(out_buf_t *o, uint8_t c) {
    if (o->len < o->cap) {
        o->buf[o->len++] = c;
    }
}

static inline void buf_putn(out_buf_t *o, const uint8_t *s, size_t n) {
    if (o->len >= o->cap || n == 0) return;
    size_t avail = o->cap - o->len;
    if (n > avail) n = avail;
    memcpy(o->buf + o->len, s, n);
    o->len += n;
}

static inline void buf_puts(out_buf_t *o, const char *s) {
    buf_putn(o, (const uint8_t *)s, strlen(s));
}

/* ==================== Embedded SHA-256 & HMAC-SHA256 ==================== */

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

typedef struct {
    uint32_t h[8];
    uint64_t total_len;
    uint8_t block[64];
    size_t block_len;
} sha256_ctx_t;

static void sha256_transform(uint32_t h[8], const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[4 * i] << 24) | ((uint32_t)b[4 * i + 1] << 16) |
               ((uint32_t)b[4 * i + 2] << 8) | (uint32_t)b[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], bb = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = bb; bb = a; a = t1 + t2;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->h[0] = 0x6a09e667U; ctx->h[1] = 0xbb67ae85U;
    ctx->h[2] = 0x3c6ef372U; ctx->h[3] = 0xa54ff53aU;
    ctx->h[4] = 0x510e527fU; ctx->h[5] = 0x9b05688cU;
    ctx->h[6] = 0x1f83d9abU; ctx->h[7] = 0x5be0cd19U;
    ctx->total_len = 0;
    ctx->block_len = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += len;
    while (len > 0) {
        size_t take = 64 - ctx->block_len;
        if (take > len) take = len;
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        data += take;
        len -= take;
        if (ctx->block_len == 64) {
            sha256_transform(ctx->h, ctx->block);
            ctx->block_len = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->total_len * 8;
    ctx->block[ctx->block_len++] = 0x80;
    if (ctx->block_len > 56) {
        memset(ctx->block + ctx->block_len, 0, 64 - ctx->block_len);
        sha256_transform(ctx->h, ctx->block);
        ctx->block_len = 0;
    }
    memset(ctx->block + ctx->block_len, 0, 56 - ctx->block_len);
    for (int i = 0; i < 8; i++) {
        ctx->block[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha256_transform(ctx->h, ctx->block);
    for (int i = 0; i < 8; i++) {
        out[4 * i]     = (uint8_t)(ctx->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(ctx->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(ctx->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)(ctx->h[i]);
    }
}

static void sha256_once(const uint8_t *data, size_t len, uint8_t out[32]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[32]) {
    uint8_t kblock[64];
    memset(kblock, 0, sizeof(kblock));
    if (key_len > 64) {
        sha256_once(key, key_len, kblock);
    } else {
        memcpy(kblock, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = kblock[i] ^ 0x36;
        opad[i] = kblock[i] ^ 0x5c;
    }
    uint8_t inner[32];
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64);
    sha256_update(&ctx, msg, msg_len);
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, out);
}

/* ==================== Embedded 1024-bit RSA-PKCS1v15-SHA256 ==================== */

static uint32_t mont_n0inv(uint32_t n0) {
    uint32_t x = 1;
    for (int i = 0; i < 5; i++) x *= 2U - n0 * x;
    return (uint32_t)(0U - x);
}

static void mont_mul(uint32_t r[32], const uint32_t a[32], const uint32_t b[32],
                     const uint32_t n[32], uint32_t n0inv) {
    uint32_t t[34];
    memset(t, 0, sizeof(t));
    for (int i = 0; i < 32; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 32; j++) {
            uint64_t prod = (uint64_t)a[i] * b[j] + t[j] + c;
            t[j] = (uint32_t)prod;
            c = prod >> 32;
        }
        uint64_t sum = (uint64_t)t[32] + c;
        t[32] = (uint32_t)sum;
        t[33] = (uint32_t)(sum >> 32);

        uint32_t m = t[0] * n0inv;
        c = ((uint64_t)t[0] + (uint64_t)m * n[0]) >> 32;
        for (int j = 1; j < 32; j++) {
            uint64_t prod = (uint64_t)t[j] + (uint64_t)m * n[j] + c;
            t[j - 1] = (uint32_t)prod;
            c = prod >> 32;
        }
        sum = (uint64_t)t[32] + c;
        t[31] = (uint32_t)sum;
        t[32] = t[33] + (uint32_t)(sum >> 32);
        t[33] = 0;
    }
    uint32_t sub[32];
    uint64_t borrow = 0;
    for (int j = 0; j < 32; j++) {
        uint64_t diff = (uint64_t)t[j] - n[j] - borrow;
        sub[j] = (uint32_t)diff;
        borrow = (diff >> 63) & 1U;
    }
    if (t[32] || !borrow) {
        memcpy(r, sub, 32 * sizeof(uint32_t));
    } else {
        memcpy(r, t, 32 * sizeof(uint32_t));
    }
}

static void compute_r2_mod_n(uint32_t rr[32], const uint32_t n[32]) {
    memset(rr, 0, 32 * sizeof(uint32_t));
    rr[0] = 1;
    for (int bit = 0; bit < 2048; bit++) {
        uint32_t carry = 0;
        for (int j = 0; j < 32; j++) {
            uint32_t next_c = rr[j] >> 31;
            rr[j] = (rr[j] << 1) | carry;
            carry = next_c;
        }
        uint32_t sub[32];
        uint64_t borrow = 0;
        for (int j = 0; j < 32; j++) {
            uint64_t diff = (uint64_t)rr[j] - n[j] - borrow;
            sub[j] = (uint32_t)diff;
            borrow = (diff >> 63) & 1U;
        }
        if (carry || !borrow) {
            memcpy(rr, sub, 32 * sizeof(uint32_t));
        }
    }
}

static void bytes_to_limbs(const uint8_t in[128], uint32_t limbs[32]) {
    for (int i = 0; i < 32; i++) {
        int off = (31 - i) * 4;
        limbs[i] = ((uint32_t)in[off] << 24) | ((uint32_t)in[off + 1] << 16) |
                   ((uint32_t)in[off + 2] << 8) | (uint32_t)in[off + 3];
    }
}

static void limbs_to_bytes(const uint32_t limbs[32], uint8_t out[128]) {
    for (int i = 0; i < 32; i++) {
        int off = (31 - i) * 4;
        out[off]     = (uint8_t)(limbs[i] >> 24);
        out[off + 1] = (uint8_t)(limbs[i] >> 16);
        out[off + 2] = (uint8_t)(limbs[i] >> 8);
        out[off + 3] = (uint8_t)(limbs[i]);
    }
}

static void hex_to_limbs(const char *hex, uint32_t limbs[32]) {
    uint8_t bytes[128];
    for (int i = 0; i < 128; i++) {
        uint8_t hi = (uint8_t)hex[2 * i];
        uint8_t lo = (uint8_t)hex[2 * i + 1];
        hi = (hi >= 'a') ? (uint8_t)(hi - 'a' + 10) : (hi >= 'A' ? (uint8_t)(hi - 'A' + 10) : (uint8_t)(hi - '0'));
        lo = (lo >= 'a') ? (uint8_t)(lo - 'a' + 10) : (lo >= 'A' ? (uint8_t)(lo - 'A' + 10) : (uint8_t)(lo - '0'));
        bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    bytes_to_limbs(bytes, limbs);
}

static void rsa1024_sign_sha256(const uint8_t *msg, size_t msg_len,
                                const uint32_t n[32], const uint32_t d[32],
                                const uint32_t rr[32], uint32_t n0inv,
                                uint8_t sig_out[128]) {
    static const uint8_t DIGEST_INFO_SHA256[19] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
        0x00, 0x04, 0x20
    };
    uint8_t hash[32];
    sha256_once(msg, msg_len, hash);

    uint8_t em[128];
    em[0] = 0x00;
    em[1] = 0x01;
    memset(em + 2, 0xFF, 74);
    em[76] = 0x00;
    memcpy(em + 77, DIGEST_INFO_SHA256, 19);
    memcpy(em + 96, hash, 32);

    uint32_t m[32], base[32], acc[32], one[32];
    bytes_to_limbs(em, m);
    memset(one, 0, sizeof(one));
    one[0] = 1;

    mont_mul(base, m, rr, n, n0inv);
    mont_mul(acc, one, rr, n, n0inv);

    for (int i = 31; i >= 0; i--) {
        uint32_t w = d[i];
        for (int b = 31; b >= 0; b--) {
            mont_mul(acc, acc, acc, n, n0inv);
            if ((w >> b) & 1U) {
                mont_mul(acc, acc, base, n, n0inv);
            }
        }
    }
    uint32_t res[32];
    mont_mul(res, acc, one, n, n0inv);
    limbs_to_bytes(res, sig_out);
}

/* ==================== Deterministic Keys from harnesses/jwt/test_keys.rb ==================== */

static const char HMAC_SECRET[] = "fuzz-hs-secret-key-32bytes-012345";

static const char RSA_PUB_PEM[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDTeCSwozGtBpBF0v2frcYeKATe\n"
    "9RhEVgan/TIIco5qnFYmDbtgV/cv74MQ0n/w0jAdjwHIPWryHOdwGz5VJODwBFVF\n"
    "ulVV23QDe1EmzBe1ssAnKVs+vBLzv1OAozmVF2G+XPmburn+ZmFvAmYaIEji/L17\n"
    "9JORswmhQ1z5S921UwIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

static const char LEAF_X5T[] = "fLrM20dR38T4HZ9pZM0s6PT0BWE";

static const char LEAF_CERT[] =
    "MIIBnDCCAQWgAwIBAgIBAjANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQDDApGdXp6"
    "Um9vdENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowEzERMA8GA1UE"
    "AwwIRnV6ekxlYWYwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBANN4JLCjMa0G"
    "kEXS/Z+txh4oBN71GERWBqf9MghyjmqcViYNu2BX9y/vgxDSf/DSMB2PAcg9avIc"
    "53AbPlUk4PAEVUW6VVXbdAN7USbMF7WywCcpWz68EvO/U4CjOZUXYb5c+Zu6uf5m"
    "YW8CZhogSOL8vXv0k5GzCaFDXPlL3bVTAgMBAAEwDQYJKoZIhvcNAQELBQADgYEA"
    "HVc02lTHAsfXrKYQ021uTaEelzEKX/oCBrH+hS4CflRzEavdxvlT1VqCA3ochjr1"
    "WIjnU2BE6pIR7CrbGPq5ef2r39T2XVbbYMu4gSKuiColDLn3xcUYk0/NQr2lt6C8"
    "z7gNcHjLM5LEUJ0Ns2w413a2tngTxA+YQqdyZORVAfM=";

static const char ROOT_CA_CERT[] =
    "MIIBwzCCASygAwIBAgIBATANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQDDApGdXp6"
    "Um9vdENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowFTETMBEGA1UE"
    "AwwKRnV6elJvb3RDQTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAy581OdR5"
    "NoImWpVebwJpDjsUKgCEii2WCv1NHZ1tQsGI3jcRqRuWEyD7gx9OWTMYPMnQCZyu"
    "Uq8ErbLNHCx0n+jLVWWgh5VekcM/NHzC142ENGu3u+BWzTsrg36qAw8C6pLnSlHW"
    "iNz0MgEBrsYW4ks0FAd08jk7iluBukbCHWcCAwEAAaMjMCEwDwYDVR0TAQH/BAUw"
    "AwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADgYEARWOrkEGwodOb"
    "xuLLhStuxthvk/5tp/aLxzGHhG9taHJDncBxRYkSUJpVq5l3/qhp9UQ9m6cbuySA"
    "K5i2cRABh/cavfntJQo0bJyO2uClCmEItpkR8RwnKl8YbdfOrs05rrpwGbElsK0W"
    "NvgwuYDc2web+SMQI9Z3SsjCDZp4XqU=";

static const char REVOKED_CERT[] =
    "MIIBnzCCAQigAwIBAgIBAzANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQDDApGdXp6"
    "Um9vdENBMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowFjEUMBIGA1UE"
    "AwwLRnV6elJldm9rZWQwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBANN4JLCj"
    "Ma0GkEXS/Z+txh4oBN71GERWBqf9MghyjmqcViYNu2BX9y/vgxDSf/DSMB2PAcg9"
    "avIc53AbPlUk4PAEVUW6VVXbdAN7USbMF7WywCcpWz68EvO/U4CjOZUXYb5c+Zu6"
    "uf5mYW8CZhogSOL8vXv0k5GzCaFDXPlL3bVTAgMBAAEwDQYJKoZIhvcNAQELBQAD"
    "gYEAWNUEOqFJ08YxAhnhqEJso6k7pmn1JQe9FmHPcIJc654kwpoqh3f6yY4LE4j2"
    "HQNmbdDQ8tB2exTLYAVqLHSAr96z+GrWkqQKk7bLR9x7xtPeKmQKrZg0UG+wpejp"
    "gRBFra7FDBxW+yaEJkPcXACRT8EuHxEUHMP6MUY9wJ/yCSI=";

static const char ROGUE_CERT[] =
    "MIIBnDCCAQWgAwIBAgIBYzANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDDAlGdXp6"
    "Um9ndWUwHhcNMjAwMTAxMDAwMDAwWhcNNDAwMTAxMDAwMDAwWjAUMRIwEAYDVQQD"
    "DAlGdXp6Um9ndWUwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAOJSjLDHiJsj"
    "5jMwsety58tpPWFZkHmg7g5FdIwSht+A3OmQ1GNWOIBsHYFD3VFbyqo35orNYZQZ"
    "jMko9LevtFZJZzJxMPCydBWW2syaZeyl+7SmFjTutRM6vRfcQ/gt5aZuzUcCwxPz"
    "KTCSxwhVNTp5gQ9rJk9PXR0WyQlEmaElAgMBAAEwDQYJKoZIhvcNAQELBQADgYEA"
    "l66gjg527O0pD/3euaDjgSl85HEV/4mPUwnOX0K4sAOr4cUxdYUcMYHczNL1OkNP"
    "z/DxPU6DLbYZIIM5TGIsz8xSN2URNKEqBOPOkbjSMzZYzn//K3AwUJuic+hwn+hG"
    "MkaMPHTdBz1GyQVLN4wU0nU4bB+/L2yxM0SaW9qVvdE=";

static const char RSA_PRIV_N_HEX[] =
    "D37824B0A331AD069045D2FD9FADC61E2804DEF518445606A7FD3208728E6A9C"
    "56260DBB6057F72FEF8310D27FF0D2301D8F01C83D6AF21CE7701B3E5524E0F0"
    "045545BA5555DB74037B5126CC17B5B2C027295B3EBC12F3BF5380A339951761"
    "BE5CF99BBAB9FE66616F02661A2048E2FCBD7BF49391B309A1435CF94BDDB553";

static const char RSA_PRIV_D_HEX[] =
    "0896173F48D10A8A7AAF2B1AFB31CE1A895B7146185F25F30D3D1D9BF432CE27"
    "5CE41CA8A007D25492F00A6DD19E109ABD8881F504716435423C6E0EC0DC4779"
    "C47A3256670EA973DF92EEDAF25750D42E7CBC53B18739DB691171B211BFCCB3"
    "8AB074B37FB1CE638EF1142D07CF4CD32E49B7ECE6019AA554E095B1C0161591";

static const char ROGUE_N_HEX[] =
    "E2528CB0C7889B23E63330B1EB72E7CB693D61599079A0EE0E45748C1286DF80"
    "DCE990D4635638806C1D8143DD515BCAAA37E68ACD6194198CC928F4B7AFB456"
    "4967327130F0B2741596DACC9A65ECA5FBB4A61634EEB5133ABD17DC43F82DE5"
    "A66ECD4702C313F3293092C70855353A79810F6B264F4F5D1D16C9094499A125";

static const char ROGUE_D_HEX[] =
    "9246F473D5A32F527698A3627B611AFBD79B3A6E5EF89DD0FF1C5905A77BD0BD"
    "430B1AF68AF5D132FFADDA3C78B0FAF8F427893431265E485D3C2EE26C4E7DE9"
    "0805D34FE9DBF869B757300C02C7884B01C48870C9BF3BA30BA2D6A6F847FD02"
    "3D9FF087253CCCC5DB114F531B64FFE40070B3391907D39F307DB61DE2312B81";

static int g_keys_init = 0;
static uint32_t g_rsa_n[32], g_rsa_d[32], g_rsa_rr[32], g_rsa_n0inv;
static uint32_t g_rogue_n[32], g_rogue_d[32], g_rogue_rr[32], g_rogue_n0inv;

static void ensure_keys_init(void) {
    if (g_keys_init) return;
    hex_to_limbs(RSA_PRIV_N_HEX, g_rsa_n);
    hex_to_limbs(RSA_PRIV_D_HEX, g_rsa_d);
    compute_r2_mod_n(g_rsa_rr, g_rsa_n);
    g_rsa_n0inv = mont_n0inv(g_rsa_n[0]);

    hex_to_limbs(ROGUE_N_HEX, g_rogue_n);
    hex_to_limbs(ROGUE_D_HEX, g_rogue_d);
    compute_r2_mod_n(g_rogue_rr, g_rogue_n);
    g_rogue_n0inv = mont_n0inv(g_rogue_n[0]);
    g_keys_init = 1;
}

/* ==================== Base64URL ==================== */

static void b64url_append(out_buf_t *o, const uint8_t *src, size_t len) {
    static const char T[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8) | src[i + 2];
        buf_putc(o, (uint8_t)T[(v >> 18) & 63]);
        buf_putc(o, (uint8_t)T[(v >> 12) & 63]);
        buf_putc(o, (uint8_t)T[(v >> 6) & 63]);
        buf_putc(o, (uint8_t)T[v & 63]);
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)src[i] << 16;
        buf_putc(o, (uint8_t)T[(v >> 18) & 63]);
        buf_putc(o, (uint8_t)T[(v >> 12) & 63]);
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8);
        buf_putc(o, (uint8_t)T[(v >> 18) & 63]);
        buf_putc(o, (uint8_t)T[(v >> 12) & 63]);
        buf_putc(o, (uint8_t)T[(v >> 6) & 63]);
    }
}

/* ==================== JWT Generator VM ==================== */

static const char *const ALGS[] = {
    "HS256", "RS256", "ES256", "PS256", "HS384", "HS512", "none", "NONE", "hs256"
};
#define NUM_ALGS (sizeof(ALGS) / sizeof(ALGS[0]))

static const char *const KIDS[] = {
    "rsa-1", "ec-1", "hs-1", "enc-1", "", "../etc/passwd", NULL
};
#define NUM_KIDS (sizeof(KIDS) / sizeof(KIDS[0]))

static const char *const CRIT_JSON[] = {
    "[\"exp\"]", "[\"b64\"]", "[\"unknown_crit\"]", "[]", "\"exp\"", "123"
};
#define NUM_CRIT (sizeof(CRIT_JSON) / sizeof(CRIT_JSON[0]))

static const char *const CLAIM_NAMES[] = {
    "exp", "nbf", "iat", "iss", "aud", "sub", "jti", "role", "admin"
};
#define NUM_CLAIMS (sizeof(CLAIM_NAMES) / sizeof(CLAIM_NAMES[0]))

typedef struct {
    const uint8_t *bc;
    size_t bc_len;
    size_t pos;
} jwt_vm_t;

static inline uint8_t next_byte_or(jwt_vm_t *vm, uint8_t def) {
    if (vm->pos >= vm->bc_len) return def;
    return vm->bc[vm->pos++];
}

static inline const char *pick_str(jwt_vm_t *vm, const char *const *arr, size_t n) {
    return arr[next_byte_or(vm, 0) % n];
}

static void append_claim_value(out_buf_t *o, uint8_t tag) {
    switch (tag % 12) {
    case 0:  buf_puts(o, "1797486400"); break;       /* now + 86400 */
    case 1:  buf_puts(o, "1797313600"); break;       /* now - 86400 */
    case 2:  buf_puts(o, "\"trusted\""); break;
    case 3:  buf_puts(o, "\"app\""); break;
    case 4:  buf_puts(o, "\"user1\""); break;
    case 5:  buf_puts(o, "[\"app\",\"other\"]"); break;
    case 6:  buf_puts(o, "\"1797403600\""); break;   /* (now + 3600).to_s */
    case 7:  buf_puts(o, "1.0e+300"); break;
    case 8:  buf_puts(o, "-1"); break;
    case 9:  buf_puts(o, "null"); break;
    case 10: buf_puts(o, "true"); break;
    default: buf_puts(o, "{\"nested\":\"val\"}"); break;
    }
}

static const char *build_header_and_payload(jwt_vm_t *vm,
                                            out_buf_t *hdr_out,
                                            out_buf_t *body_out) {
    const char *alg = pick_str(vm, ALGS, NUM_ALGS);
    const char *kid = KIDS[next_byte_or(vm, 0) % NUM_KIDS];
    int has_x5t = (next_byte_or(vm, 0) & 0x03) == 3;
    int has_crit = (next_byte_or(vm, 0) & 0x01) != 0;
    const char *crit = has_crit ? pick_str(vm, CRIT_JSON, NUM_CRIT) : NULL;

    buf_puts(hdr_out, "{\"alg\":\"");
    buf_puts(hdr_out, alg);
    buf_puts(hdr_out, "\",\"typ\":\"JWT\"");
    if (kid) {
        buf_puts(hdr_out, ",\"kid\":\"");
        buf_puts(hdr_out, kid);
        buf_putc(hdr_out, '"');
    }
    if (has_x5t) {
        buf_puts(hdr_out, ",\"x5t\":\"");
        buf_puts(hdr_out, LEAF_X5T);
        buf_putc(hdr_out, '"');
    }
    if (crit) {
        buf_puts(hdr_out, ",\"crit\":");
        buf_puts(hdr_out, crit);
    }
    buf_putc(hdr_out, '}');

    unsigned n_claims = (next_byte_or(vm, 3) % 7) + 1;
    int claim_tag[NUM_CLAIMS];
    int claim_order[NUM_CLAIMS];
    size_t order_len = 0;
    for (size_t i = 0; i < NUM_CLAIMS; i++) claim_tag[i] = -1;

    for (unsigned i = 0; i < n_claims; i++) {
        size_t k = next_byte_or(vm, 0) % NUM_CLAIMS;
        uint8_t v = next_byte_or(vm, 0);
        if (claim_tag[k] < 0) {
            claim_order[order_len++] = (int)k;
        }
        claim_tag[k] = (int)v;
    }

    buf_putc(body_out, '{');
    for (size_t i = 0; i < order_len; i++) {
        if (i > 0) buf_putc(body_out, ',');
        int k = claim_order[i];
        buf_putc(body_out, '"');
        buf_puts(body_out, CLAIM_NAMES[k]);
        buf_puts(body_out, "\":");
        append_claim_value(body_out, (uint8_t)claim_tag[k]);
    }
    buf_putc(body_out, '}');

    return alg;
}

static void emit_mutated_token(jwt_vm_t *vm, out_buf_t *out,
                               const uint8_t *si, size_t si_len,
                               const uint8_t *sig, size_t sig_len) {
    unsigned mut = next_byte_or(vm, 0) % 8;
    if (mut == 7) buf_putc(out, ' ');
    buf_putn(out, si, si_len);
    buf_putc(out, '.');
    if (mut != 5) {
        b64url_append(out, sig, sig_len);
    }
    if (mut == 4) {
        buf_putc(out, '=');
    } else if (mut == 6) {
        buf_puts(out, ".extra");
    } else if (mut == 7) {
        buf_putc(out, '\n');
    }
}

static void build_signed_jwt(jwt_vm_t *vm, out_buf_t *out) {
    uint8_t hdr_buf[512], body_buf[512], si_buf[1536];
    out_buf_t hdr = { hdr_buf, 0, sizeof(hdr_buf) };
    out_buf_t body = { body_buf, 0, sizeof(body_buf) };
    const char *alg = build_header_and_payload(vm, &hdr, &body);

    int use_rs256 = (strcmp(alg, "RS256") == 0);
    unsigned alg_bits = use_rs256 ? 1U : 0U;
    unsigned mode_pick = next_byte_or(vm, 0) % 6;
    if (mode_pick == 3) alg_bits = 3;
    else if (mode_pick == 4) alg_bits = 6;
    else if (mode_pick == 5) alg_bits = 7;
    unsigned strict_bit = (unsigned)(next_byte_or(vm, 0) & 0x01) << 6;
    unsigned nil_kid_bit = (unsigned)(next_byte_or(vm, 0) & 0x01) << 7;
    uint8_t flags = (uint8_t)((alg_bits << 3) | strict_bit | nil_kid_bit);

    out_buf_t si = { si_buf, 0, sizeof(si_buf) };
    b64url_append(&si, hdr.buf, hdr.len);
    buf_putc(&si, '.');
    b64url_append(&si, body.buf, body.len);

    uint8_t sig[128];
    size_t sig_len;
    if (use_rs256) {
        rsa1024_sign_sha256(si.buf, si.len, g_rsa_n, g_rsa_d, g_rsa_rr, g_rsa_n0inv, sig);
        sig_len = 128;
    } else {
        hmac_sha256((const uint8_t *)HMAC_SECRET, sizeof(HMAC_SECRET) - 1,
                    si.buf, si.len, sig);
        sig_len = 32;
    }

    buf_putc(out, flags);
    emit_mutated_token(vm, out, si.buf, si.len, sig, sig_len);
}

static void build_signed_claims_pair(jwt_vm_t *vm, out_buf_t *out) {
    uint8_t hdr_buf[512], body_buf[512];
    out_buf_t hdr = { hdr_buf, 0, sizeof(hdr_buf) };
    out_buf_t body = { body_buf, 0, sizeof(body_buf) };
    (void)build_header_and_payload(vm, &hdr, &body);

    unsigned alg_bits = next_byte_or(vm, 0) % 2;
    uint8_t flags = (uint8_t)(0x01U | (alg_bits << 3));
    buf_putc(out, flags);
    buf_putn(out, hdr.buf, hdr.len);
    buf_putc(out, 0x00);
    buf_putn(out, body.buf, body.len);
}

static void build_x5c_jwt(jwt_vm_t *vm, out_buf_t *out) {
    static const char *const X5C_ALGS[] = { "RS256", "HS256", "none" };
    uint8_t tmp_hdr[512], body_buf[512], hdr_buf[2048], si_buf[3584];
    out_buf_t dummy = { tmp_hdr, 0, sizeof(tmp_hdr) };
    out_buf_t body = { body_buf, 0, sizeof(body_buf) };
    (void)build_header_and_payload(vm, &dummy, &body);

    unsigned variant = next_byte_or(vm, 0) % 5;
    const char *alg = pick_str(vm, X5C_ALGS, 3);

    out_buf_t hdr = { hdr_buf, 0, sizeof(hdr_buf) };
    buf_puts(&hdr, "{\"alg\":\"");
    buf_puts(&hdr, alg);
    buf_puts(&hdr, "\",\"typ\":\"JWT\",\"x5c\":[");
    switch (variant) {
    case 0:
        buf_putc(&hdr, '"'); buf_puts(&hdr, LEAF_CERT); buf_putc(&hdr, '"');
        break;
    case 1:
        buf_putc(&hdr, '"'); buf_puts(&hdr, LEAF_CERT);
        buf_puts(&hdr, "\",\""); buf_puts(&hdr, ROOT_CA_CERT); buf_putc(&hdr, '"');
        break;
    case 2:
        buf_putc(&hdr, '"'); buf_puts(&hdr, REVOKED_CERT); buf_putc(&hdr, '"');
        break;
    case 3:
        buf_putc(&hdr, '"'); buf_puts(&hdr, ROGUE_CERT); buf_putc(&hdr, '"');
        break;
    default:
        buf_puts(&hdr, "\"not-a-cert\"");
        break;
    }
    buf_puts(&hdr, "]}");

    out_buf_t si = { si_buf, 0, sizeof(si_buf) };
    b64url_append(&si, hdr.buf, hdr.len);
    buf_putc(&si, '.');
    b64url_append(&si, body.buf, body.len);

    uint8_t sig[128];
    if (variant == 3) {
        rsa1024_sign_sha256(si.buf, si.len, g_rogue_n, g_rogue_d, g_rogue_rr, g_rogue_n0inv, sig);
    } else {
        rsa1024_sign_sha256(si.buf, si.len, g_rsa_n, g_rsa_d, g_rsa_rr, g_rsa_n0inv, sig);
    }

    uint8_t tok_buf[4096];
    out_buf_t tok = { tok_buf, 0, sizeof(tok_buf) };
    emit_mutated_token(vm, &tok, si.buf, si.len, sig, 128);

    uint8_t strict_bit = (uint8_t)((next_byte_or(vm, 0) & 0x01) << 6);
    buf_putc(out, (uint8_t)(0x04U | strict_bit));
    buf_putn(out, tok.buf, tok.len);
}

static void build_nested_jwt(jwt_vm_t *vm, out_buf_t *out) {
    static const char *const INNER_ALGS[] = { "HS256", "RS256", "none" };
    static const char *const CTYS[] = { "JWT", "jwt", "JWT ", "text/plain" };

    uint8_t tmp_hdr[512], body_buf[512];
    out_buf_t dummy = { tmp_hdr, 0, sizeof(tmp_hdr) };
    out_buf_t body = { body_buf, 0, sizeof(body_buf) };
    (void)build_header_and_payload(vm, &dummy, &body);

    const char *inner_alg = pick_str(vm, INNER_ALGS, 3);
    uint8_t ihdr_buf[128], isi_buf[1024], itok_buf[1280];
    out_buf_t ihdr = { ihdr_buf, 0, sizeof(ihdr_buf) };
    buf_puts(&ihdr, "{\"alg\":\"");
    buf_puts(&ihdr, inner_alg);
    buf_puts(&ihdr, "\",\"typ\":\"JWT\"}");

    out_buf_t isi = { isi_buf, 0, sizeof(isi_buf) };
    b64url_append(&isi, ihdr.buf, ihdr.len);
    buf_putc(&isi, '.');
    b64url_append(&isi, body.buf, body.len);

    uint8_t isig[128];
    size_t isig_len;
    if (strcmp(inner_alg, "RS256") == 0) {
        rsa1024_sign_sha256(isi.buf, isi.len, g_rsa_n, g_rsa_d, g_rsa_rr, g_rsa_n0inv, isig);
        isig_len = 128;
    } else {
        hmac_sha256((const uint8_t *)HMAC_SECRET, sizeof(HMAC_SECRET) - 1,
                    isi.buf, isi.len, isig);
        isig_len = 32;
    }

    out_buf_t itok = { itok_buf, 0, sizeof(itok_buf) };
    buf_putn(&itok, isi.buf, isi.len);
    buf_putc(&itok, '.');
    b64url_append(&itok, isig, isig_len);

    const char *cty = pick_str(vm, CTYS, 4);
    int has_crit = (next_byte_or(vm, 0) & 0x01) != 0;
    const char *crit = has_crit ? pick_str(vm, CRIT_JSON, NUM_CRIT) : NULL;

    uint8_t ohdr_buf[256], osi_buf[2560];
    out_buf_t ohdr = { ohdr_buf, 0, sizeof(ohdr_buf) };
    buf_puts(&ohdr, "{\"alg\":\"RS256\",\"cty\":\"");
    buf_puts(&ohdr, cty);
    buf_putc(&ohdr, '"');
    if (crit) {
        buf_puts(&ohdr, ",\"crit\":");
        buf_puts(&ohdr, crit);
    }
    buf_putc(&ohdr, '}');

    out_buf_t osi = { osi_buf, 0, sizeof(osi_buf) };
    b64url_append(&osi, ohdr.buf, ohdr.len);
    buf_putc(&osi, '.');
    b64url_append(&osi, itok.buf, itok.len);

    uint8_t osig[128];
    rsa1024_sign_sha256(osi.buf, osi.len, g_rsa_n, g_rsa_d, g_rsa_rr, g_rsa_n0inv, osig);

    uint8_t strict_bit = (uint8_t)((next_byte_or(vm, 0) & 0x01) << 6);
    buf_putc(out, (uint8_t)(0x05U | strict_bit));
    buf_putn(out, osi.buf, osi.len);
    buf_putc(out, '.');
    b64url_append(out, osig, 128);
}

static void build_alg_confusion_jwt(jwt_vm_t *vm, out_buf_t *out) {
    uint8_t tmp_hdr[512], body_buf[512], si_buf[1024];
    out_buf_t dummy = { tmp_hdr, 0, sizeof(tmp_hdr) };
    out_buf_t body = { body_buf, 0, sizeof(body_buf) };
    (void)build_header_and_payload(vm, &dummy, &body);

    static const char HDR[] = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    out_buf_t si = { si_buf, 0, sizeof(si_buf) };
    b64url_append(&si, (const uint8_t *)HDR, sizeof(HDR) - 1);
    buf_putc(&si, '.');
    b64url_append(&si, body.buf, body.len);

    uint8_t sig[32];
    hmac_sha256((const uint8_t *)RSA_PUB_PEM, sizeof(RSA_PUB_PEM) - 1,
                si.buf, si.len, sig);

    buf_putc(out, (uint8_t)(5U << 3));
    buf_putn(out, si.buf, si.len);
    buf_putc(out, '.');
    b64url_append(out, sig, 32);
}

static void build_jwk(jwt_vm_t *vm, out_buf_t *out) {
    static const char *const KTYS[] = { "RSA", "EC", "oct", "AKP", "OKP", "bogus" };
    static const char *const CRVS[] = { "P-256", "P-384", "P-521", "secp256k1", "bogus" };
    static const char *const ML_ALGS[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "bogus" };

    const char *kty = pick_str(vm, KTYS, 6);
    uint8_t jwk_buf[512];
    out_buf_t jwk = { jwk_buf, 0, sizeof(jwk_buf) };

    if (strcmp(kty, "RSA") == 0) {
        const char *kid = KIDS[next_byte_or(vm, 0) % NUM_KIDS];
        static const uint8_t N_RAW[4] = { 1, 2, 3, 4 };
        static const uint8_t E_RAW[3] = { 1, 0, 1 };
        buf_puts(&jwk, "{\"kty\":\"RSA\",\"kid\":\"");
        if (kid) buf_puts(&jwk, kid);
        buf_puts(&jwk, "\",\"n\":\"");
        b64url_append(&jwk, N_RAW, sizeof(N_RAW));
        buf_puts(&jwk, "\",\"e\":\"");
        b64url_append(&jwk, E_RAW, sizeof(E_RAW));
        buf_puts(&jwk, "\"}");
    } else if (strcmp(kty, "EC") == 0) {
        const char *crv = pick_str(vm, CRVS, 5);
        uint8_t ax[32], by[32];
        memset(ax, 'A', 32);
        memset(by, 'B', 32);
        buf_puts(&jwk, "{\"kty\":\"EC\",\"crv\":\"");
        buf_puts(&jwk, crv);
        buf_puts(&jwk, "\",\"x\":\"");
        b64url_append(&jwk, ax, 32);
        buf_puts(&jwk, "\",\"y\":\"");
        b64url_append(&jwk, by, 32);
        buf_puts(&jwk, "\"}");
    } else if (strcmp(kty, "oct") == 0) {
        static const char SEC[] = "secret-key";
        buf_puts(&jwk, "{\"kty\":\"oct\",\"k\":\"");
        b64url_append(&jwk, (const uint8_t *)SEC, sizeof(SEC) - 1);
        buf_puts(&jwk, "\"}");
    } else if (strcmp(kty, "AKP") == 0) {
        const char *alg = pick_str(vm, ML_ALGS, 4);
        uint8_t pub[32];
        memset(pub, 'P', 32);
        buf_puts(&jwk, "{\"kty\":\"AKP\",\"alg\":\"");
        buf_puts(&jwk, alg);
        buf_puts(&jwk, "\",\"pub\":\"");
        b64url_append(&jwk, pub, 32);
        buf_puts(&jwk, "\"}");
    } else {
        buf_puts(&jwk, "{\"kty\":\"");
        buf_puts(&jwk, kty);
        buf_puts(&jwk, "\",\"kid\":\"k1\"}");
    }

    int wrap_keys = (next_byte_or(vm, 0) & 0x01) == 0;
    buf_putc(out, 0x02);
    if (wrap_keys) {
        buf_puts(out, "{\"keys\":[");
        buf_putn(out, jwk.buf, jwk.len);
        buf_puts(out, "]}");
    } else {
        buf_putn(out, jwk.buf, jwk.len);
    }
}

size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out) {
    if (!out || max_out == 0) return 0;
    ensure_keys_init();

    jwt_vm_t vm = { bc, bc ? bc_len : 0, 0 };
    out_buf_t o = { out, 0, max_out };

    unsigned kind = next_byte_or(&vm, 0) % 14;
    switch (kind) {
    case 0: case 1:
        build_jwk(&vm, &o);
        break;
    case 2: case 3: case 4: case 5:
        build_signed_jwt(&vm, &o);
        break;
    case 6: case 7: case 8:
        build_signed_claims_pair(&vm, &o);
        break;
    case 9: case 10:
        build_x5c_jwt(&vm, &o);
        break;
    case 11: case 12:
        build_nested_jwt(&vm, &o);
        break;
    default:
        build_alg_confusion_jwt(&vm, &o);
        break;
    }

    return o.len;
}
