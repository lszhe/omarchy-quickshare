/*
 * Omarchy Native Quick Share Daemon (C + OpenSSL EVP)
 * - Ultra-low idle & peak memory footprint (~2 MB RSS)
 * - Hardware-accelerated AES-256-CBC / HMAC-SHA256 / ECDH-P256 / HKDF-SHA256
 * - TCP_NODELAY + 4MB socket buffers + 512KB streaming chunks
 * - Full Nearby Connections + UKEY2 + Quick Share wire_format.proto (send & receive)
 * - Binds port 53317 by default (already open in ufw) with automatic ephemeral fallback
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#define SERVICE_TYPE "_FC9F5ED42C8A._tcp"
#define DEFAULT_PORT 53317
#define CHUNK_SIZE (512 * 1024)
#define MAX_PEERS 32
#define MAX_TRANSFERS 20
#define MAX_FILES_PER_XFER 64

/* ---------- Dynamic Byte Buffer ---------- */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} buf_t;

static void buf_init(buf_t *b) { b->data = NULL; b->len = 0; b->cap = 0; }
static void buf_free(buf_t *b) { free(b->data); b->data = NULL; b->len = 0; b->cap = 0; }
static void buf_reserve(buf_t *b, size_t add) {
    if (b->len + add <= b->cap) return;
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < b->len + add) ncap *= 2;
    b->data = realloc(b->data, ncap);
    b->cap = ncap;
}
static void buf_push(buf_t *b, const void *src, size_t n) {
    if (!n) return;
    buf_reserve(b, n);
    memcpy(b->data + b->len, src, n);
    b->len += n;
}
static void buf_push_u8(buf_t *b, uint8_t v) { buf_reserve(b, 1); b->data[b->len++] = v; }

/* ---------- Protobuf Wire Helpers ---------- */
static void pb_varint(buf_t *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7F);
        v >>= 7;
        if (v) byte |= 0x80;
        buf_push_u8(b, byte);
    } while (v);
}
static void pb_field_varint(buf_t *b, uint32_t fnum, uint64_t v) {
    pb_varint(b, ((uint64_t)fnum << 3) | 0);
    pb_varint(b, v);
}
static void pb_field_bytes(buf_t *b, uint32_t fnum, const void *data, size_t len) {
    pb_varint(b, ((uint64_t)fnum << 3) | 2);
    pb_varint(b, len);
    buf_push(b, data, len);
}
static void pb_field_str(buf_t *b, uint32_t fnum, const char *s) {
    pb_field_bytes(b, fnum, s, strlen(s));
}

static bool pb_read_varint(const uint8_t *buf, size_t len, size_t *off, uint64_t *out) {
    uint64_t res = 0;
    int shift = 0;
    while (*off < len) {
        uint8_t byte = buf[(*off)++];
        res |= (uint64_t)(byte & 0x7F) << shift;
        if (!(byte & 0x80)) { *out = res; return true; }
        shift += 7;
        if (shift > 63) return false;
    }
    return false;
}

typedef struct {
    uint32_t fnum;
    uint8_t wtype;
    uint64_t v_int;
    const uint8_t *v_ptr;
    size_t v_len;
} pb_field_t;

static bool pb_next(const uint8_t *buf, size_t len, size_t *off, pb_field_t *f) {
    if (*off >= len) return false;
    uint64_t tag = 0;
    if (!pb_read_varint(buf, len, off, &tag)) return false;
    f->fnum = (uint32_t)(tag >> 3);
    f->wtype = (uint8_t)(tag & 7);
    f->v_int = 0; f->v_ptr = NULL; f->v_len = 0;
    if (f->wtype == 0) {
        return pb_read_varint(buf, len, off, &f->v_int);
    } else if (f->wtype == 1) {
        if (*off + 8 > len) return false;
        memcpy(&f->v_int, buf + *off, 8);
        *off += 8;
        return true;
    } else if (f->wtype == 2) {
        uint64_t blen = 0;
        if (!pb_read_varint(buf, len, off, &blen)) return false;
        if (*off + blen > len) return false;
        f->v_ptr = buf + *off;
        f->v_len = (size_t)blen;
        *off += (size_t)blen;
        return true;
    } else if (f->wtype == 5) {
        if (*off + 4 > len) return false;
        uint32_t v32 = 0;
        memcpy(&v32, buf + *off, 4);
        f->v_int = v32;
        *off += 4;
        return true;
    }
    return false;
}

static bool pb_find_bytes(const uint8_t *buf, size_t len, uint32_t fnum, const uint8_t **ptr, size_t *out_len) {
    size_t off = 0; pb_field_t f;
    while (pb_next(buf, len, &off, &f)) {
        if (f.fnum == fnum && f.wtype == 2) { *ptr = f.v_ptr; *out_len = f.v_len; return true; }
    }
    return false;
}

static bool pb_find_varint(const uint8_t *buf, size_t len, uint32_t fnum, uint64_t *val) {
    size_t off = 0; pb_field_t f;
    while (pb_next(buf, len, &off, &f)) {
        if (f.fnum == fnum && f.wtype == 0) { *val = f.v_int; return true; }
    }
    return false;
}

/* ---------- Base64URL (no padding) ---------- */
static const char B64U[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static size_t b64url_encode(const uint8_t *in, size_t len, char *out) {
    size_t i = 0, j = 0;
    while (i < len) {
        uint32_t a = in[i++];
        uint32_t b = i < len ? in[i++] : 0;
        uint32_t c = i < len ? in[i++] : 0;
        size_t rem = (i > len) ? 0 : 0; (void)rem;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = B64U[(triple >> 18) & 0x3F];
        out[j++] = B64U[(triple >> 12) & 0x3F];
        out[j++] = B64U[(triple >> 6) & 0x3F];
        out[j++] = B64U[triple & 0x3F];
    }
    size_t mod = len % 3;
    if (mod == 1) j -= 2;
    else if (mod == 2) j -= 1;
    out[j] = '\0';
    return j;
}

static int b64u_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

static size_t b64url_decode(const char *in, uint8_t *out, size_t max_out) {
    size_t len = strlen(in), i = 0, j = 0;
    while (i < len) {
        int v[4] = {0, 0, 0, 0};
        int cnt = 0;
        while (cnt < 4 && i < len) {
            char c = in[i++];
            if (c == '=') break;
            int val = b64u_val(c);
            if (val >= 0) v[cnt++] = val;
        }
        if (cnt >= 2 && j < max_out) out[j++] = (uint8_t)((v[0] << 2) | (v[1] >> 4));
        if (cnt >= 3 && j < max_out) out[j++] = (uint8_t)(((v[1] & 0xF) << 4) | (v[2] >> 2));
        if (cnt >= 4 && j < max_out) out[j++] = (uint8_t)(((v[2] & 3) << 6) | v[3]);
    }
    return j;
}

/* ---------- Crypto: UKEY2 + SecureMessage ---------- */
typedef struct {
    EVP_PKEY *pkey;
    buf_t pub_proto;
    buf_t client_init_raw;
    buf_t server_init_raw;
    char auth_string[8];
    uint8_t enc_key[32];
    uint8_t enc_mac[32];
    uint8_t dec_key[32];
    uint8_t dec_mac[32];
    uint32_t send_seq;
    uint32_t recv_seq;
} ukey2_t;

static void bn_to_twos_comp(const BIGNUM *bn, uint8_t *out, size_t *out_len) {
    uint8_t raw[32];
    memset(raw, 0, 32);
    BN_bn2binpad(bn, raw, 32);
    if (raw[0] & 0x80) {
        out[0] = 0x00;
        memcpy(out + 1, raw, 32);
        *out_len = 33;
    } else {
        memcpy(out, raw, 32);
        *out_len = 32;
    }
}

static bool hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *out, size_t out_len) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!pctx) return false;
    bool ok = EVP_PKEY_derive_init(pctx) > 0 &&
              EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) > 0 &&
              EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, (int)salt_len) > 0 &&
              EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, (int)ikm_len) > 0 &&
              EVP_PKEY_CTX_add1_hkdf_info(pctx, info, (int)info_len) > 0 &&
              EVP_PKEY_derive(pctx, out, &out_len) > 0;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

static bool ukey2_init(ukey2_t *u) {
    memset(u, 0, sizeof(*u));
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!kctx) return false;
    if (EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(kctx, &u->pkey) <= 0) {
        EVP_PKEY_CTX_free(kctx);
        return false;
    }
    EVP_PKEY_CTX_free(kctx);

    BIGNUM *bx = NULL, *by = NULL;
    EVP_PKEY_get_bn_param(u->pkey, OSSL_PKEY_PARAM_EC_PUB_X, &bx);
    EVP_PKEY_get_bn_param(u->pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &by);
    uint8_t xb[33], yb[33];
    size_t xl = 0, yl = 0;
    bn_to_twos_comp(bx, xb, &xl);
    bn_to_twos_comp(by, yb, &yl);
    BN_free(bx); BN_free(by);

    buf_t ec; buf_init(&ec);
    pb_field_bytes(&ec, 1, xb, xl);
    pb_field_bytes(&ec, 2, yb, yl);
    pb_field_varint(&u->pub_proto, 1, 1); /* EC_P256 = 1 */
    pb_field_bytes(&u->pub_proto, 2, ec.data, ec.len);
    buf_free(&ec);
    return true;
}

static void ukey2_free(ukey2_t *u) {
    if (u->pkey) EVP_PKEY_free(u->pkey);
    buf_free(&u->pub_proto);
    buf_free(&u->client_init_raw);
    buf_free(&u->server_init_raw);
}

static bool ukey2_derive(ukey2_t *u, const uint8_t *peer_gpk, size_t peer_gpk_len, bool is_client) {
    const uint8_t *ec_p = NULL; size_t ec_l = 0;
    if (!pb_find_bytes(peer_gpk, peer_gpk_len, 2, &ec_p, &ec_l)) return false;
    const uint8_t *xp = NULL, *yp = NULL; size_t xl = 0, yl = 0;
    if (!pb_find_bytes(ec_p, ec_l, 1, &xp, &xl) || !pb_find_bytes(ec_p, ec_l, 2, &yp, &yl)) return false;

    /* Strip sign padding byte if 33 bytes with leading 0x00 */
    uint8_t pub_uncomp[65];
    pub_uncomp[0] = 0x04;
    memset(pub_uncomp + 1, 0, 64);
    if (xl > 32) { xp += (xl - 32); xl = 32; }
    if (yl > 32) { yp += (yl - 32); yl = 32; }
    memcpy(pub_uncomp + 1 + (32 - xl), xp, xl);
    memcpy(pub_uncomp + 33 + (32 - yl), yp, yl);

    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
    OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub_uncomp, 65);
    OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *peer_key = NULL;
    bool ok = fctx && EVP_PKEY_fromdata_init(fctx) > 0 &&
              EVP_PKEY_fromdata(fctx, &peer_key, EVP_PKEY_PUBLIC_KEY, params) > 0;
    EVP_PKEY_CTX_free(fctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    if (!ok || !peer_key) return false;

    uint8_t shared[64];
    size_t shared_len = sizeof(shared);
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(u->pkey, NULL);
    ok = dctx && EVP_PKEY_derive_init(dctx) > 0 &&
         EVP_PKEY_derive_set_peer(dctx, peer_key) > 0 &&
         EVP_PKEY_derive(dctx, shared, &shared_len) > 0;
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(peer_key);
    if (!ok) return false;

    uint8_t dhs[32];
    SHA256(shared, shared_len, dhs);

    buf_t info; buf_init(&info);
    buf_push(&info, u->client_init_raw.data, u->client_init_raw.len);
    buf_push(&info, u->server_init_raw.data, u->server_init_raw.len);

    uint8_t auth_b[32], next_sec[32];
    hkdf_sha256(dhs, 32, (const uint8_t *)"UKEY2 v1 auth", 13, info.data, info.len, auth_b, 32);
    hkdf_sha256(dhs, 32, (const uint8_t *)"UKEY2 v1 next", 13, info.data, info.len, next_sec, 32);
    buf_free(&info);

    int32_t pin_i = (int32_t)(((uint32_t)auth_b[0] << 24) | ((uint32_t)auth_b[1] << 16) |
                              ((uint32_t)auth_b[2] << 8) | (uint32_t)auth_b[3]);
    int pin = abs(pin_i) % 10000;
    snprintf(u->auth_string, sizeof(u->auth_string), "%04d", pin);

    uint8_t salt_d2d[32], salt_sec[32];
    SHA256((const uint8_t *)"D2D", 3, salt_d2d);
    SHA256((const uint8_t *)"SecureMessage", 13, salt_sec);

    uint8_t c2s[32], s2c[32];
    hkdf_sha256(next_sec, 32, salt_d2d, 32, (const uint8_t *)"client", 6, c2s, 32);
    hkdf_sha256(next_sec, 32, salt_d2d, 32, (const uint8_t *)"server", 6, s2c, 32);

    uint8_t c_enc[32], c_mac[32], s_enc[32], s_mac[32];
    hkdf_sha256(c2s, 32, salt_sec, 32, (const uint8_t *)"ENC:2", 5, c_enc, 32);
    hkdf_sha256(c2s, 32, salt_sec, 32, (const uint8_t *)"SIG:1", 5, c_mac, 32);
    hkdf_sha256(s2c, 32, salt_sec, 32, (const uint8_t *)"ENC:2", 5, s_enc, 32);
    hkdf_sha256(s2c, 32, salt_sec, 32, (const uint8_t *)"SIG:1", 5, s_mac, 32);

    if (is_client) {
        memcpy(u->enc_key, c_enc, 32); memcpy(u->enc_mac, c_mac, 32);
        memcpy(u->dec_key, s_enc, 32); memcpy(u->dec_mac, s_mac, 32);
    } else {
        memcpy(u->enc_key, s_enc, 32); memcpy(u->enc_mac, s_mac, 32);
        memcpy(u->dec_key, c_enc, 32); memcpy(u->dec_mac, c_mac, 32);
    }
    return true;
}

static bool ukey2_encrypt(ukey2_t *u, const uint8_t *pt, size_t pt_len, buf_t *out) {
    u->send_seq++;
    buf_t d2d; buf_init(&d2d);
    pb_field_bytes(&d2d, 1, pt, pt_len);
    pb_field_varint(&d2d, 2, u->send_seq);

    uint8_t iv[16];
    RAND_bytes(iv, 16);

    uint8_t *ct = malloc(d2d.len + 32);
    int out1 = 0, out2 = 0;
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    bool ok = cctx &&
              EVP_EncryptInit_ex(cctx, EVP_aes_256_cbc(), NULL, u->enc_key, iv) == 1 &&
              EVP_EncryptUpdate(cctx, ct, &out1, d2d.data, (int)d2d.len) == 1 &&
              EVP_EncryptFinal_ex(cctx, ct + out1, &out2) == 1;
    EVP_CIPHER_CTX_free(cctx);
    buf_free(&d2d);
    if (!ok) { free(ct); return false; }
    size_t ct_len = (size_t)(out1 + out2);

    buf_t meta; buf_init(&meta);
    pb_field_varint(&meta, 1, 13); /* DEVICE_TO_DEVICE_MESSAGE = 13 */
    pb_field_varint(&meta, 2, 1);

    buf_t hdr; buf_init(&hdr);
    pb_field_varint(&hdr, 1, 1); /* HMAC_SHA256 */
    pb_field_varint(&hdr, 2, 2); /* AES_256_CBC */
    pb_field_bytes(&hdr, 5, iv, 16);
    pb_field_bytes(&hdr, 6, meta.data, meta.len);
    buf_free(&meta);

    buf_t hab; buf_init(&hab);
    pb_field_bytes(&hab, 1, hdr.data, hdr.len);
    pb_field_bytes(&hab, 2, ct, ct_len);
    buf_free(&hdr);
    free(ct);

    uint8_t sig[32];
    unsigned int sig_len = 32;
    HMAC(EVP_sha256(), u->enc_mac, 32, hab.data, hab.len, sig, &sig_len);

    out->len = 0;
    pb_field_bytes(out, 1, hab.data, hab.len);
    pb_field_bytes(out, 2, sig, sig_len);
    buf_free(&hab);
    return true;
}

static bool ukey2_decrypt(ukey2_t *u, const uint8_t *sm, size_t sm_len, buf_t *out) {
    const uint8_t *hab_p = NULL, *sig_p = NULL;
    size_t hab_l = 0, sig_l = 0;
    if (!pb_find_bytes(sm, sm_len, 1, &hab_p, &hab_l) ||
        !pb_find_bytes(sm, sm_len, 2, &sig_p, &sig_l) || sig_l != 32) return false;

    uint8_t exp_sig[32]; unsigned int exp_l = 32;
    HMAC(EVP_sha256(), u->dec_mac, 32, hab_p, hab_l, exp_sig, &exp_l);
    if (CRYPTO_memcmp(sig_p, exp_sig, 32) != 0) return false;

    const uint8_t *hdr_p = NULL, *ct_p = NULL, *iv_p = NULL;
    size_t hdr_l = 0, ct_l = 0, iv_l = 0;
    if (!pb_find_bytes(hab_p, hab_l, 1, &hdr_p, &hdr_l) ||
        !pb_find_bytes(hab_p, hab_l, 2, &ct_p, &ct_l) ||
        !pb_find_bytes(hdr_p, hdr_l, 5, &iv_p, &iv_l) || iv_l != 16) return false;

    uint8_t *pt = malloc(ct_l + 32);
    int out1 = 0, out2 = 0;
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    bool ok = cctx &&
              EVP_DecryptInit_ex(cctx, EVP_aes_256_cbc(), NULL, u->dec_key, iv_p) == 1 &&
              EVP_DecryptUpdate(cctx, pt, &out1, ct_p, (int)ct_l) == 1 &&
              EVP_DecryptFinal_ex(cctx, pt + out1, &out2) == 1;
    EVP_CIPHER_CTX_free(cctx);
    if (!ok) { free(pt); return false; }

    size_t pt_l = (size_t)(out1 + out2);
    uint64_t seq = 0;
    const uint8_t *msg_p = NULL; size_t msg_l = 0;
    pb_find_varint(pt, pt_l, 2, &seq);
    u->recv_seq++;
    if (seq != u->recv_seq || !pb_find_bytes(pt, pt_l, 1, &msg_p, &msg_l)) {
        free(pt);
        return false;
    }
    out->len = 0;
    buf_push(out, msg_p, msg_l);
    free(pt);
    return true;
}

/* ---------- Socket I/O Helpers ---------- */
static void tune_socket(int fd) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int bufsz = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
}

static void set_sock_timeout(int fd, int sec) {
    struct timeval tv = { .tv_sec = sec, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static bool send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n <= 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += n; len -= (size_t)n;
    }
    return true;
}

static bool recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        p += n; len -= (size_t)n;
    }
    return true;
}

static bool write_frame(int fd, const uint8_t *data, size_t len) {
    uint32_t be = htonl((uint32_t)len);
    return send_all(fd, &be, 4) && send_all(fd, data, len);
}

static bool read_frame(int fd, buf_t *out) {
    uint32_t be = 0;
    if (!recv_all(fd, &be, 4)) return false;
    uint32_t len = ntohl(be);
    if (len > 64 * 1024 * 1024) return false;
    out->len = 0;
    buf_reserve(out, len);
    if (!recv_all(fd, out->data, len)) return false;
    out->len = len;
    return true;
}

/* ---------- Quick Share Frame Builders ---------- */
static void encode_endpoint_info(buf_t *out, const char *name, int dev_type, bool visible) {
    out->len = 0;
    size_t nlen = strlen(name);
    if (nlen > 200) nlen = 200;
    uint8_t first = (uint8_t)(((visible ? 0 : 1) << 4) | ((dev_type & 7) << 1));
    buf_push_u8(out, first);
    uint8_t zeros[16] = {0};
    buf_push(out, zeros, 16);
    buf_push_u8(out, (uint8_t)nlen);
    buf_push(out, name, nlen);
}

static void build_conn_req(buf_t *out, const char *ep_id, const char *name, const uint8_t *ep_info, size_t ep_len) {
    buf_t req; buf_init(&req);
    pb_field_str(&req, 1, ep_id);
    pb_field_str(&req, 2, name);
    uint32_t nonce = 1; RAND_bytes((uint8_t *)&nonce, 4);
    pb_field_varint(&req, 4, nonce & 0x7FFFFFFF);
    pb_field_varint(&req, 5, 5); /* WIFI_LAN */
    pb_field_bytes(&req, 6, ep_info, ep_len);
    buf_t v1; buf_init(&v1);
    pb_field_varint(&v1, 1, 1);
    pb_field_bytes(&v1, 2, req.data, req.len);
    out->len = 0;
    pb_field_varint(out, 1, 1);
    pb_field_bytes(out, 2, v1.data, v1.len);
    buf_free(&req); buf_free(&v1);
}

static void build_conn_resp(buf_t *out, int status) {
    buf_t r; buf_init(&r);
    pb_field_varint(&r, 1, (uint64_t)status);
    pb_field_varint(&r, 3, status == 0 ? 1 : 2);
    buf_t v1; buf_init(&v1);
    pb_field_varint(&v1, 1, 2);
    pb_field_bytes(&v1, 3, r.data, r.len);
    out->len = 0;
    pb_field_varint(out, 1, 1);
    pb_field_bytes(out, 2, v1.data, v1.len);
    buf_free(&r); buf_free(&v1);
}

static void build_keep_alive(buf_t *out, bool ack) {
    buf_t ka; buf_init(&ka);
    pb_field_varint(&ka, 1, ack ? 1 : 0);
    buf_t v1; buf_init(&v1);
    pb_field_varint(&v1, 1, 5);
    pb_field_bytes(&v1, 6, ka.data, ka.len);
    out->len = 0;
    pb_field_varint(out, 1, 1);
    pb_field_bytes(out, 2, v1.data, v1.len);
    buf_free(&ka); buf_free(&v1);
}

static void build_payload_transfer(buf_t *out, int64_t pl_id, int pl_type, int64_t total_size,
                                   int64_t offset, const uint8_t *chunk, size_t chunk_len, int flags) {
    buf_t hdr; buf_init(&hdr);
    pb_field_varint(&hdr, 1, (uint64_t)pl_id);
    pb_field_varint(&hdr, 2, (uint64_t)pl_type);
    pb_field_varint(&hdr, 3, (uint64_t)total_size);

    buf_t ch; buf_init(&ch);
    pb_field_varint(&ch, 1, (uint64_t)flags);
    pb_field_varint(&ch, 2, (uint64_t)offset);
    if (chunk_len > 0) pb_field_bytes(&ch, 3, chunk, chunk_len);

    buf_t pt; buf_init(&pt);
    pb_field_varint(&pt, 1, 1); /* DATA */
    pb_field_bytes(&pt, 2, hdr.data, hdr.len);
    pb_field_bytes(&pt, 3, ch.data, ch.len);

    buf_t v1; buf_init(&v1);
    pb_field_varint(&v1, 1, 3); /* PAYLOAD_TRANSFER */
    pb_field_bytes(&v1, 4, pt.data, pt.len);

    out->len = 0;
    pb_field_varint(out, 1, 1);
    pb_field_bytes(out, 2, v1.data, v1.len);
    buf_free(&hdr); buf_free(&ch); buf_free(&pt); buf_free(&v1);
}

static void build_qs_pke(buf_t *out) {
    uint8_t sid[6], sdata[72];
    RAND_bytes(sid, 6); RAND_bytes(sdata, 72);
    buf_t pke; buf_init(&pke);
    pb_field_bytes(&pke, 1, sdata, 72);
    pb_field_bytes(&pke, 2, sid, 6);
    buf_t v1; buf_init(&v1);
    pb_field_varint(&v1, 1, 3); /* PAIRED_KEY_ENCRYPTION = 3 */
    pb_field_bytes(&v1, 4, pke.data, pke.len);
    out->len = 0;
    pb_field_varint(out, 1, 1);
    pb_field_bytes(out, 2, v1.data, v1.len);
    buf_free(&pke); buf_free(&v1);
}

static void build_qs_pkr(buf_t *out, int status) {
    buf_t pkr; buf_init(&pkr);
    pb_field_varint(&pkr, 1, (uint64_t)status);
    buf_t v1; buf_init(&v1);
    pb_field_varint(&v1, 1, 4); /* PAIRED_KEY_RESULT = 4 */
    pb_field_bytes(&v1, 5, pkr.data, pkr.len);
    out->len = 0;
    pb_field_varint(out, 1, 1);
    pb_field_bytes(out, 2, v1.data, v1.len);
    buf_free(&pkr); buf_free(&v1);
}

static void build_qs_response(buf_t *out, bool accept) {
    buf_t resp; buf_init(&resp);
    pb_field_varint(&resp, 1, accept ? 1 : 2);
    buf_t v1; buf_init(&v1);
    pb_field_varint(&v1, 1, 2); /* RESPONSE = 2 */
    pb_field_bytes(&v1, 3, resp.data, resp.len);
    out->len = 0;
    pb_field_varint(out, 1, 1);
    pb_field_bytes(out, 2, v1.data, v1.len);
    buf_free(&resp); buf_free(&v1);
}

/* ---------- Daemon State ---------- */
typedef struct {
    char id[16];
    char service_name[64];
    char name[128];
    int device_type;
    bool visible;
    char ip[64];
    int port;
    double last_seen;
} peer_t;

typedef struct {
    char id[16];
    char direction[16];
    char peer_name[128];
    char pin[8];
    char file_names[MAX_FILES_PER_XFER][256];
    int file_count;
    int64_t total_bytes;
    int64_t transferred_bytes;
    double progress;
    char status[32];
    char error[256];
    double created_at;
    /* pending incoming decision */
    bool has_decision;
    bool decided;
    bool accepted;
    pthread_cond_t cond;
} transfer_t;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_stop = 0;
static char g_endpoint_id[5];
static char g_service_name[32];
static char g_device_name[128] = "Omarchy";
static bool g_visible = true;
static char g_download_dir[512];
static int g_port = 0;
static int g_listen_fd = -1;
static pid_t g_avahi_pid = -1;
static char g_cfg_path[512];
static char g_state_path[512];
static char g_sock_path[512];

static peer_t g_peers[MAX_PEERS];
static int g_peer_count = 0;
static transfer_t g_transfers[MAX_TRANSFERS];
static int g_transfer_count = 0;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static void json_escape(FILE *f, const char *s) {
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"') fputs("\\\"", f);
        else if (c == '\\') fputs("\\\\", f);
        else if (c == '\n') fputs("\\n", f);
        else if (c == '\r') fputs("\\r", f);
        else if (c == '\t') fputs("\\t", f);
        else if (c < 0x20) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
    fputc('"', f);
}

static void ensure_dir(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = 0; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
}

static void save_config_locked(void) {
    char tmp[528];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_cfg_path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "{\n  \"device_name\": "); json_escape(f, g_device_name);
    fprintf(f, ",\n  \"visible\": %s,\n  \"download_dir\": ", g_visible ? "true" : "false");
    json_escape(f, g_download_dir);
    fprintf(f, ",\n  \"port\": %d\n}\n", g_port);
    fclose(f);
    rename(tmp, g_cfg_path);
}

static bool json_get_str(const char *json, const char *key, char *out, size_t max_out) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < max_out) {
        if (*p == '\\' && p[1]) { p++; }
        out[i++] = *p++;
    }
    out[i] = '\0';
    return true;
}

static bool json_get_bool(const char *json, const char *key, bool *out) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
    if (strncmp(p, "true", 4) == 0) { *out = true; return true; }
    if (strncmp(p, "false", 5) == 0) { *out = false; return true; }
    return false;
}

static bool json_get_int(const char *json, const char *key, int *out) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
    if (!isdigit((unsigned char)*p) && *p != '-') return false;
    *out = atoi(p);
    return true;
}

static void load_config(void) {
    const char *home = getenv("HOME");
    if (!home) home = "/tmp";
    char cfg_dir[512], state_dir[512];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/.config/quickshare-omarchy", home);
    snprintf(state_dir, sizeof(state_dir), "%s/.local/state/quickshare-omarchy", home);
    ensure_dir(cfg_dir);
    ensure_dir(state_dir);
    snprintf(g_cfg_path, sizeof(g_cfg_path), "%s/config.json", cfg_dir);
    snprintf(g_state_path, sizeof(g_state_path), "%s/state.json", state_dir);
    snprintf(g_sock_path, sizeof(g_sock_path), "%s/ctl.sock", state_dir);
    snprintf(g_download_dir, sizeof(g_download_dir), "%s/Downloads", home);
    gethostname(g_device_name, sizeof(g_device_name) - 1);

    FILE *f = fopen(g_cfg_path, "r");
    if (f) {
        char buf[4096];
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        buf[n] = '\0';
        fclose(f);
        json_get_str(buf, "device_name", g_device_name, sizeof(g_device_name));
        json_get_bool(buf, "visible", &g_visible);
        json_get_str(buf, "download_dir", g_download_dir, sizeof(g_download_dir));
        json_get_int(buf, "port", &g_port);
    }
}

static void write_state(void) {
    char tmp[528];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_state_path);
    pthread_mutex_lock(&g_lock);
    FILE *f = fopen(tmp, "w");
    if (f) {
        double now = now_sec();
        fprintf(f, "{\"running\":true,\"pid\":%d,\"port\":%d,\"endpoint_id\":", (int)getpid(), g_port);
        json_escape(f, g_endpoint_id);
        fprintf(f, ",\"device_name\":"); json_escape(f, g_device_name);
        fprintf(f, ",\"visible\":%s,\"download_dir\":", g_visible ? "true" : "false");
        json_escape(f, g_download_dir);
        fprintf(f, ",\"peers\":[");
        bool first = true;
        for (int i = 0; i < g_peer_count; i++) {
            if (now - g_peers[i].last_seen > 45.0) continue;
            if (!first) fputc(',', f);
            first = false;
            fprintf(f, "{\"id\":"); json_escape(f, g_peers[i].id);
            fprintf(f, ",\"service_name\":"); json_escape(f, g_peers[i].service_name);
            fprintf(f, ",\"name\":"); json_escape(f, g_peers[i].name);
            fprintf(f, ",\"device_type\":%d,\"visible\":%s,\"ip\":", g_peers[i].device_type,
                    g_peers[i].visible ? "true" : "false");
            json_escape(f, g_peers[i].ip);
            fprintf(f, ",\"port\":%d,\"last_seen\":%.3f}", g_peers[i].port, g_peers[i].last_seen);
        }
        fprintf(f, "],\"transfers\":[");
        for (int i = 0; i < g_transfer_count; i++) {
            if (i > 0) fputc(',', f);
            transfer_t *t = &g_transfers[i];
            fprintf(f, "{\"id\":"); json_escape(f, t->id);
            fprintf(f, ",\"direction\":"); json_escape(f, t->direction);
            fprintf(f, ",\"peer_name\":"); json_escape(f, t->peer_name);
            fprintf(f, ",\"pin\":"); json_escape(f, t->pin);
            fprintf(f, ",\"files\":[");
            for (int j = 0; j < t->file_count; j++) {
                if (j > 0) fputc(',', f);
                json_escape(f, t->file_names[j]);
            }
            fprintf(f, "],\"total_bytes\":%lld,\"transferred_bytes\":%lld,\"progress\":%.4f,\"status\":",
                    (long long)t->total_bytes, (long long)t->transferred_bytes, t->progress);
            json_escape(f, t->status);
            fprintf(f, ",\"error\":"); json_escape(f, t->error);
            fprintf(f, ",\"created_at\":%.3f}", t->created_at);
        }
        fprintf(f, "],\"updated_at\":%.3f}\n", now);
        fclose(f);
        rename(tmp, g_state_path);
    }
    pthread_mutex_unlock(&g_lock);
}

static void notify_user(const char *title, const char *body) {
    pid_t pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) { dup2(devnull, 0); dup2(devnull, 1); dup2(devnull, 2); close(devnull); }
        execlp("omarchy-notification-send", "omarchy-notification-send", title, body, (char *)NULL);
        execlp("notify-send", "notify-send", title, body, (char *)NULL);
        _exit(127);
    }
}

static void restart_mdns_publish(void) {
    pthread_mutex_lock(&g_lock);
    if (g_avahi_pid > 0) {
        kill(g_avahi_pid, SIGTERM);
        waitpid(g_avahi_pid, NULL, 0);
        g_avahi_pid = -1;
    }
    if (!g_visible) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    buf_t ep; buf_init(&ep);
    encode_endpoint_info(&ep, g_device_name, 3, true);
    char b64[512], txt[540], port_str[16];
    b64url_encode(ep.data, ep.len, b64);
    buf_free(&ep);
    snprintf(txt, sizeof(txt), "n=%s", b64);
    snprintf(port_str, sizeof(port_str), "%d", g_port);

    pid_t pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) { dup2(devnull, 0); dup2(devnull, 1); dup2(devnull, 2); close(devnull); }
        execlp("avahi-publish-service", "avahi-publish-service",
               g_service_name, SERVICE_TYPE, port_str, txt, (char *)NULL);
        _exit(127);
    }
    g_avahi_pid = pid;
    pthread_mutex_unlock(&g_lock);
}

static bool is_local_ip(const char *ip) {
    if (strncmp(ip, "127.", 4) == 0) return true;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return false;
    bool match = false;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        char addr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, addr, sizeof(addr));
        if (strcmp(addr, ip) == 0) { match = true; break; }
    }
    freeifaddrs(ifa);
    return match;
}

static void scan_peers_once(void) {
    FILE *fp = popen("avahi-browse -r -p -t " SERVICE_TYPE " 2>/dev/null", "r");
    if (!fp) return;
    double now = now_sec();
    char line[2048];
    pthread_mutex_lock(&g_lock);
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] != '=') continue;
        char *parts[12] = {0};
        int n = 0;
        char *tok = line;
        while (n < 11 && tok) {
            parts[n++] = tok;
            char *sep = strchr(tok, ';');
            if (sep) { *sep = '\0'; tok = sep + 1; }
            else break;
        }
        if (n < 10 || strcmp(parts[2], "IPv4") != 0) continue;
        const char *svc = parts[3];
        const char *ip = parts[7];
        int port = atoi(parts[8]);
        if (strcmp(svc, g_service_name) == 0 || port <= 0 || is_local_ip(ip)) continue;

        char pid_str[16] = {0};
        uint8_t svc_raw[32];
        size_t svc_l = b64url_decode(svc, svc_raw, sizeof(svc_raw));
        if (svc_l >= 5 && svc_raw[0] == 0x23) {
            memcpy(pid_str, svc_raw + 1, 4);
            pid_str[4] = '\0';
        } else {
            snprintf(pid_str, sizeof(pid_str), "%.15s", svc);
        }

        char dev_name[128];
        snprintf(dev_name, sizeof(dev_name), "%s", pid_str);
        int dev_type = 0;
        bool vis = true;
        const char *npos = strstr(parts[9], "\"n=");
        if (npos) {
            npos += 3;
            const char *nend = strchr(npos, '"');
            if (nend) {
                char nb64[512];
                size_t nl = (size_t)(nend - npos);
                if (nl >= sizeof(nb64)) nl = sizeof(nb64) - 1;
                memcpy(nb64, npos, nl); nb64[nl] = '\0';
                uint8_t ep_raw[300];
                size_t el = b64url_decode(nb64, ep_raw, sizeof(ep_raw));
                if (el >= 18) {
                    vis = ((ep_raw[0] >> 4) & 1) == 0;
                    dev_type = (ep_raw[0] >> 1) & 7;
                    size_t slen = ep_raw[17];
                    if (18 + slen <= el && slen > 0) {
                        if (slen >= sizeof(dev_name)) slen = sizeof(dev_name) - 1;
                        memcpy(dev_name, ep_raw + 18, slen);
                        dev_name[slen] = '\0';
                    }
                }
            }
        }

        int idx = -1;
        for (int i = 0; i < g_peer_count; i++) {
            if (strcmp(g_peers[i].id, pid_str) == 0) { idx = i; break; }
        }
        if (idx < 0 && g_peer_count < MAX_PEERS) idx = g_peer_count++;
        if (idx >= 0) {
            snprintf(g_peers[idx].id, sizeof(g_peers[idx].id), "%s", pid_str);
            snprintf(g_peers[idx].service_name, sizeof(g_peers[idx].service_name), "%s", svc);
            snprintf(g_peers[idx].name, sizeof(g_peers[idx].name), "%s", dev_name);
            g_peers[idx].device_type = dev_type;
            g_peers[idx].visible = vis;
            snprintf(g_peers[idx].ip, sizeof(g_peers[idx].ip), "%s", ip);
            g_peers[idx].port = port;
            g_peers[idx].last_seen = now;
        }
    }
    /* prune stale */
    int w = 0;
    for (int i = 0; i < g_peer_count; i++) {
        if (now - g_peers[i].last_seen <= 45.0) {
            if (w != i) g_peers[w] = g_peers[i];
            w++;
        }
    }
    g_peer_count = w;
    pthread_mutex_unlock(&g_lock);
    pclose(fp);
    write_state();
}

static transfer_t *alloc_transfer_locked(const char *dir, const char *peer_name) {
    if (g_transfer_count >= MAX_TRANSFERS) {
        memmove(&g_transfers[1], &g_transfers[0], sizeof(transfer_t) * (MAX_TRANSFERS - 1));
    } else {
        if (g_transfer_count > 0)
            memmove(&g_transfers[1], &g_transfers[0], sizeof(transfer_t) * g_transfer_count);
        g_transfer_count++;
    }
    transfer_t *t = &g_transfers[0];
    memset(t, 0, sizeof(*t));
    uint8_t rnd[5]; RAND_bytes(rnd, 5);
    snprintf(t->id, sizeof(t->id), "%02x%02x%02x%02x%02x", rnd[0], rnd[1], rnd[2], rnd[3], rnd[4]);
    snprintf(t->direction, sizeof(t->direction), "%s", dir);
    snprintf(t->peer_name, sizeof(t->peer_name), "%s", peer_name);
    t->created_at = now_sec();
    pthread_cond_init(&t->cond, NULL);
    return t;
}

static transfer_t *find_transfer_locked(const char *tid) {
    for (int i = 0; i < g_transfer_count; i++) {
        if (strcmp(g_transfers[i].id, tid) == 0) return &g_transfers[i];
    }
    return NULL;
}

static bool send_enc_frame(int fd, ukey2_t *u, const buf_t *plain, buf_t *enc_tmp) {
    return ukey2_encrypt(u, plain->data, plain->len, enc_tmp) &&
           write_frame(fd, enc_tmp->data, enc_tmp->len);
}

static bool send_qs_bytes(int fd, ukey2_t *u, const buf_t *qs, int64_t pl_id, buf_t *pt_tmp, buf_t *enc_tmp) {
    build_payload_transfer(pt_tmp, pl_id, 1, (int64_t)qs->len, 0, qs->data, qs->len, 0);
    if (!send_enc_frame(fd, u, pt_tmp, enc_tmp)) return false;
    build_payload_transfer(pt_tmp, pl_id, 1, (int64_t)qs->len, (int64_t)qs->len, NULL, 0, 1);
    return send_enc_frame(fd, u, pt_tmp, enc_tmp);
}

static bool recv_enc_v1(int fd, ukey2_t *u, buf_t *raw_tmp, buf_t *dec_out, buf_t *ka_tmp, buf_t *enc_tmp,
                        const uint8_t **v1_p, size_t *v1_l, uint64_t *v1_type) {
    while (true) {
        if (!read_frame(fd, raw_tmp)) return false;
        if (!ukey2_decrypt(u, raw_tmp->data, raw_tmp->len, dec_out)) return false;
        if (!pb_find_bytes(dec_out->data, dec_out->len, 2, v1_p, v1_l)) continue;
        *v1_type = 0;
        pb_find_varint(*v1_p, *v1_l, 1, v1_type);
        if (*v1_type == 5) { /* KEEP_ALIVE */
            const uint8_t *kp = NULL; size_t kl = 0; uint64_t ack = 0;
            if (pb_find_bytes(*v1_p, *v1_l, 6, &kp, &kl)) pb_find_varint(kp, kl, 1, &ack);
            if (ack == 0) {
                build_keep_alive(ka_tmp, true);
                send_enc_frame(fd, u, ka_tmp, enc_tmp);
            }
            continue;
        }
        return true;
    }
}

static void safe_filename(const char *in, char *out, size_t max_out) {
    const char *base = strrchr(in, '/');
    base = base ? base + 1 : in;
    size_t j = 0;
    for (; *base && j + 1 < max_out; base++) {
        unsigned char c = (unsigned char)*base;
        out[j++] = (c < 0x20 || c == '/' || c == '\\') ? '_' : (char)c;
    }
    out[j] = '\0';
    if (j == 0 || strcmp(out, ".") == 0 || strcmp(out, "..") == 0) {
        snprintf(out, max_out, "file_%lld", (long long)time(NULL));
    }
}

static void unique_dest_path(const char *dir, const char *fname, char *out, size_t max_out) {
    ensure_dir(dir);
    char clean[256];
    safe_filename(fname, clean, sizeof(clean));
    snprintf(out, max_out, "%s/%s", dir, clean);
    if (access(out, F_OK) != 0) return;
    char *dot = strrchr(clean, '.');
    char stem[256], ext[64] = "";
    if (dot && dot != clean) {
        size_t sl = (size_t)(dot - clean);
        memcpy(stem, clean, sl); stem[sl] = '\0';
        snprintf(ext, sizeof(ext), "%s", dot);
    } else {
        snprintf(stem, sizeof(stem), "%s", clean);
    }
    for (int i = 1; i < 10000; i++) {
        snprintf(out, max_out, "%s/%s (%d)%s", dir, stem, i, ext);
        if (access(out, F_OK) != 0) return;
    }
}

/* ---------- Incoming Connection Handler (Phone -> PC) ---------- */
typedef struct {
    int fd;
    char ip[64];
} inc_arg_t;

typedef struct {
    char name[256];
    int64_t payload_id;
    int64_t size;
    FILE *fh;
    bool done;
} inc_file_t;

static void *incoming_worker(void *arg) {
    inc_arg_t *ia = arg;
    int fd = ia->fd;
    char peer_ip[64];
    snprintf(peer_ip, sizeof(peer_ip), "%s", ia->ip);
    free(ia);

    tune_socket(fd);
    set_sock_timeout(fd, 30);

    buf_t raw, dec, pt_tmp, enc_tmp, qs_tmp;
    buf_init(&raw); buf_init(&dec); buf_init(&pt_tmp); buf_init(&enc_tmp); buf_init(&qs_tmp);
    ukey2_t ukey;
    if (!ukey2_init(&ukey)) { close(fd); return NULL; }

    char tid[16] = {0};
    char peer_name[128];
    snprintf(peer_name, sizeof(peer_name), "%s", peer_ip);
    inc_file_t *files = NULL;
    int file_cnt = 0;

    /* 1. CONNECTION_REQUEST */
    if (!read_frame(fd, &raw)) goto cleanup;
    const uint8_t *v1_p = NULL; size_t v1_l = 0; uint64_t v1_t = 0;
    if (!pb_find_bytes(raw.data, raw.len, 2, &v1_p, &v1_l)) goto cleanup;
    pb_find_varint(v1_p, v1_l, 1, &v1_t);
    if (v1_t != 1) goto cleanup;
    const uint8_t *cr_p = NULL; size_t cr_l = 0;
    if (pb_find_bytes(v1_p, v1_l, 2, &cr_p, &cr_l)) {
        const uint8_t *ep = NULL; size_t el = 0;
        if ((pb_find_bytes(cr_p, cr_l, 6, &ep, &el) || pb_find_bytes(cr_p, cr_l, 3, &ep, &el)) && el >= 18) {
            size_t sl = ep[17];
            if (18 + sl <= el && sl > 0) {
                if (sl >= sizeof(peer_name)) sl = sizeof(peer_name) - 1;
                memcpy(peer_name, ep + 18, sl); peer_name[sl] = '\0';
            }
        }
    }

    /* 2. UKEY2 Server */
    if (!read_frame(fd, &raw)) goto cleanup;
    buf_push(&ukey.client_init_raw, raw.data, raw.len);
    const uint8_t *ci_p = NULL; size_t ci_l = 0; uint64_t mtype = 0;
    pb_find_varint(raw.data, raw.len, 1, &mtype);
    if (mtype != 2 || !pb_find_bytes(raw.data, raw.len, 2, &ci_p, &ci_l)) goto cleanup;

    uint8_t commit[64]; bool has_commit = false;
    size_t off = 0; pb_field_t f;
    while (pb_next(ci_p, ci_l, &off, &f)) {
        if (f.fnum == 3 && f.wtype == 2) {
            uint64_t cipher = 0; const uint8_t *cp = NULL; size_t cl = 0;
            pb_find_varint(f.v_ptr, f.v_len, 1, &cipher);
            if (cipher == 100 && pb_find_bytes(f.v_ptr, f.v_len, 2, &cp, &cl) && cl == 64) {
                memcpy(commit, cp, 64); has_commit = true; break;
            }
        }
    }
    if (!has_commit) goto cleanup;

    uint8_t srv_rnd[32]; RAND_bytes(srv_rnd, 32);
    buf_t si; buf_init(&si);
    pb_field_varint(&si, 1, 1);
    pb_field_bytes(&si, 2, srv_rnd, 32);
    pb_field_varint(&si, 3, 100);
    pb_field_bytes(&si, 4, ukey.pub_proto.data, ukey.pub_proto.len);
    pb_field_varint(&ukey.server_init_raw, 1, 3);
    pb_field_bytes(&ukey.server_init_raw, 2, si.data, si.len);
    buf_free(&si);
    if (!write_frame(fd, ukey.server_init_raw.data, ukey.server_init_raw.len)) goto cleanup;

    if (!read_frame(fd, &raw)) goto cleanup;
    uint8_t cf_hash[64];
    SHA512(raw.data, raw.len, cf_hash);
    if (CRYPTO_memcmp(cf_hash, commit, 64) != 0) goto cleanup;

    const uint8_t *cf_p = NULL, *peer_gpk = NULL; size_t cf_l = 0, peer_gpk_l = 0;
    if (!pb_find_bytes(raw.data, raw.len, 2, &cf_p, &cf_l) ||
        !pb_find_bytes(cf_p, cf_l, 1, &peer_gpk, &peer_gpk_l)) goto cleanup;
    if (!ukey2_derive(&ukey, peer_gpk, peer_gpk_l, false)) goto cleanup;

    /* 3. CONNECTION_RESPONSE */
    if (!read_frame(fd, &raw)) goto cleanup;
    build_conn_resp(&qs_tmp, 0);
    if (!write_frame(fd, qs_tmp.data, qs_tmp.len)) goto cleanup;

    /* 4. PAIRED_KEY_ENCRYPTION & INTRODUCTION */
    set_sock_timeout(fd, 120);
    int64_t pid_cnt = 100000 + (rand() % 800000);
    build_qs_pke(&qs_tmp);
    if (!send_qs_bytes(fd, &ukey, &qs_tmp, pid_cnt++, &pt_tmp, &enc_tmp)) goto cleanup;

    buf_t qs_accum; buf_init(&qs_accum);
    int64_t accum_pl_id = -1;
    while (true) {
        if (!recv_enc_v1(fd, &ukey, &raw, &dec, &qs_tmp, &enc_tmp, &v1_p, &v1_l, &v1_t)) {
            buf_free(&qs_accum); goto cleanup;
        }
        if (v1_t == 6) { buf_free(&qs_accum); goto cleanup; }
        if (v1_t != 3) continue;
        const uint8_t *pt_p = NULL, *hdr_p = NULL, *ch_p = NULL;
        size_t pt_l = 0, hdr_l = 0, ch_l = 0;
        if (!pb_find_bytes(v1_p, v1_l, 4, &pt_p, &pt_l)) continue;
        uint64_t pkt_t = 0; pb_find_varint(pt_p, pt_l, 1, &pkt_t);
        if (pkt_t != 1) continue;
        if (!pb_find_bytes(pt_p, pt_l, 2, &hdr_p, &hdr_l) || !pb_find_bytes(pt_p, pt_l, 3, &ch_p, &ch_l)) continue;
        uint64_t pl_id = 0, pl_type = 0, flags = 0;
        pb_find_varint(hdr_p, hdr_l, 1, &pl_id);
        pb_find_varint(hdr_p, hdr_l, 2, &pl_type);
        if (pl_type != 1) continue;
        pb_find_varint(ch_p, ch_l, 1, &flags);
        const uint8_t *dp = NULL; size_t dl = 0;
        if (pb_find_bytes(ch_p, ch_l, 3, &dp, &dl) && dl > 0) {
            if (accum_pl_id != (int64_t)pl_id) { qs_accum.len = 0; accum_pl_id = (int64_t)pl_id; }
            buf_push(&qs_accum, dp, dl);
        }
        if ((flags & 1) == 0) continue;
        if (qs_accum.len == 0) continue;

        const uint8_t *qv1_p = NULL; size_t qv1_l = 0; uint64_t qtype = 0;
        if (pb_find_bytes(qs_accum.data, qs_accum.len, 2, &qv1_p, &qv1_l)) {
            pb_find_varint(qv1_p, qv1_l, 1, &qtype);
            if (qtype == 3) { /* PAIRED_KEY_ENCRYPTION */
                build_qs_pkr(&qs_tmp, 3);
                send_qs_bytes(fd, &ukey, &qs_tmp, pid_cnt++, &pt_tmp, &enc_tmp);
            } else if (qtype == 1) { /* INTRODUCTION */
                const uint8_t *ip = NULL; size_t il = 0;
                if (pb_find_bytes(qv1_p, qv1_l, 2, &ip, &il)) {
                    files = calloc(MAX_FILES_PER_XFER, sizeof(inc_file_t));
                    size_t ioff = 0; pb_field_t inf;
                    while (pb_next(ip, il, &ioff, &inf) && file_cnt < MAX_FILES_PER_XFER) {
                        if (inf.fnum == 1 && inf.wtype == 2) {
                            const uint8_t *np = NULL; size_t nl = 0;
                            uint64_t fpid = 0, fsz = 0;
                            pb_find_bytes(inf.v_ptr, inf.v_len, 1, &np, &nl);
                            pb_find_varint(inf.v_ptr, inf.v_len, 3, &fpid);
                            pb_find_varint(inf.v_ptr, inf.v_len, 4, &fsz);
                            char raw_name[256] = "file";
                            if (np && nl > 0) {
                                if (nl >= sizeof(raw_name)) nl = sizeof(raw_name) - 1;
                                memcpy(raw_name, np, nl); raw_name[nl] = '\0';
                            }
                            safe_filename(raw_name, files[file_cnt].name, sizeof(files[file_cnt].name));
                            files[file_cnt].payload_id = (int64_t)fpid;
                            files[file_cnt].size = (int64_t)fsz;
                            file_cnt++;
                        }
                    }
                }
                qs_accum.len = 0;
                break;
            }
        }
        qs_accum.len = 0;
    }
    buf_free(&qs_accum);
    if (file_cnt == 0) goto cleanup;

    int64_t total_bytes = 0;
    for (int i = 0; i < file_cnt; i++) total_bytes += files[i].size;

    pthread_mutex_lock(&g_lock);
    transfer_t *t = alloc_transfer_locked("incoming", peer_name);
    snprintf(tid, sizeof(tid), "%s", t->id);
    snprintf(t->pin, sizeof(t->pin), "%s", ukey.auth_string);
    t->file_count = file_cnt;
    for (int i = 0; i < file_cnt; i++) snprintf(t->file_names[i], 256, "%s", files[i].name);
    t->total_bytes = total_bytes;
    snprintf(t->status, sizeof(t->status), "pending_accept");
    t->has_decision = true;
    pthread_mutex_unlock(&g_lock);
    write_state();

    char ntitle[180], nbody[320];
    snprintf(ntitle, sizeof(ntitle), "Quick Share 来自 %s", peer_name);
    snprintf(nbody, sizeof(nbody), "%s (PIN: %s) — 请在面板确认接收", files[0].name, ukey.auth_string);
    notify_user(ntitle, nbody);

    /* Wait up to 90s for accept/reject */
    struct timespec abst;
    clock_gettime(CLOCK_REALTIME, &abst);
    abst.tv_sec += 90;
    bool accepted = false;
    pthread_mutex_lock(&g_lock);
    t = find_transfer_locked(tid);
    while (t && !t->decided && !g_stop) {
        if (pthread_cond_timedwait(&t->cond, &g_lock, &abst) == ETIMEDOUT) break;
        t = find_transfer_locked(tid);
    }
    if (t) {
        accepted = t->decided && t->accepted;
        t->has_decision = false;
        if (!accepted) snprintf(t->status, sizeof(t->status), "rejected");
        else snprintf(t->status, sizeof(t->status), "transferring");
    }
    pthread_mutex_unlock(&g_lock);
    write_state();

    build_qs_response(&qs_tmp, accepted);
    send_qs_bytes(fd, &ukey, &qs_tmp, pid_cnt++, &pt_tmp, &enc_tmp);
    if (!accepted) goto cleanup;

    /* Receive FILE payloads */
    char dl_dir[512];
    pthread_mutex_lock(&g_lock);
    snprintf(dl_dir, sizeof(dl_dir), "%s", g_download_dir);
    pthread_mutex_unlock(&g_lock);

    int done_cnt = 0;
    int64_t recv_total = 0;
    double last_upd = now_sec();
    while (done_cnt < file_cnt) {
        if (!recv_enc_v1(fd, &ukey, &raw, &dec, &qs_tmp, &enc_tmp, &v1_p, &v1_l, &v1_t)) {
            pthread_mutex_lock(&g_lock);
            t = find_transfer_locked(tid);
            if (t) { snprintf(t->status, sizeof(t->status), "failed"); snprintf(t->error, sizeof(t->error), "Connection closed"); }
            pthread_mutex_unlock(&g_lock);
            write_state();
            goto cleanup;
        }
        if (v1_t != 3) continue;
        const uint8_t *pt_p = NULL, *hdr_p = NULL, *ch_p = NULL;
        size_t pt_l = 0, hdr_l = 0, ch_l = 0;
        if (!pb_find_bytes(v1_p, v1_l, 4, &pt_p, &pt_l)) continue;
        uint64_t pkt_t = 0; pb_find_varint(pt_p, pt_l, 1, &pkt_t);
        if (pkt_t != 1) continue;
        if (!pb_find_bytes(pt_p, pt_l, 2, &hdr_p, &hdr_l) || !pb_find_bytes(pt_p, pt_l, 3, &ch_p, &ch_l)) continue;
        uint64_t pl_id = 0, pl_type = 0, flags = 0;
        pb_find_varint(hdr_p, hdr_l, 1, &pl_id);
        pb_find_varint(hdr_p, hdr_l, 2, &pl_type);
        if (pl_type != 2) continue;
        pb_find_varint(ch_p, ch_l, 1, &flags);

        inc_file_t *ff = NULL;
        for (int i = 0; i < file_cnt; i++) {
            if (files[i].payload_id == (int64_t)pl_id) { ff = &files[i]; break; }
        }
        if (!ff || ff->done) continue;

        if (!ff->fh) {
            char dest[768];
            unique_dest_path(dl_dir, ff->name, dest, sizeof(dest));
            ff->fh = fopen(dest, "wb");
            if (!ff->fh) goto cleanup;
        }
        const uint8_t *dp = NULL; size_t dl = 0;
        if (pb_find_bytes(ch_p, ch_l, 3, &dp, &dl) && dl > 0) {
            fwrite(dp, 1, dl, ff->fh);
            recv_total += (int64_t)dl;
        }
        if (flags & 1) {
            fclose(ff->fh); ff->fh = NULL; ff->done = true; done_cnt++;
        }
        double now = now_sec();
        if (now - last_upd > 0.25 || done_cnt == file_cnt) {
            last_upd = now;
            pthread_mutex_lock(&g_lock);
            t = find_transfer_locked(tid);
            if (t) {
                t->transferred_bytes = recv_total;
                t->progress = total_bytes > 0 ? (double)recv_total / (double)total_bytes : 1.0;
                if (t->progress > 1.0) t->progress = 1.0;
            }
            pthread_mutex_unlock(&g_lock);
            write_state();
        }
    }

    pthread_mutex_lock(&g_lock);
    t = find_transfer_locked(tid);
    if (t) { t->transferred_bytes = total_bytes; t->progress = 1.0; snprintf(t->status, sizeof(t->status), "completed"); }
    pthread_mutex_unlock(&g_lock);
    write_state();
    snprintf(nbody, sizeof(nbody), "来自 %s：%s", peer_name, files[0].name);
    notify_user("Quick Share 接收完成", nbody);

cleanup:
    if (files) {
        for (int i = 0; i < file_cnt; i++) if (files[i].fh) fclose(files[i].fh);
        free(files);
    }
    ukey2_free(&ukey);
    buf_free(&raw); buf_free(&dec); buf_free(&pt_tmp); buf_free(&enc_tmp); buf_free(&qs_tmp);
    close(fd);
    return NULL;
}

/* ---------- Outgoing Connection Handler (PC -> Phone) ---------- */
typedef struct {
    char tid[16];
    peer_t peer;
    char paths[MAX_FILES_PER_XFER][512];
    int64_t sizes[MAX_FILES_PER_XFER];
    int file_count;
    int64_t total_bytes;
} send_arg_t;

static int guess_file_type(const char *name) {
    const char *ext = strrchr(name, '.');
    if (!ext) return 0;
    if (!strcasecmp(ext, ".jpg") || !strcasecmp(ext, ".jpeg") || !strcasecmp(ext, ".png") ||
        !strcasecmp(ext, ".webp") || !strcasecmp(ext, ".gif")) return 1;
    if (!strcasecmp(ext, ".mp4") || !strcasecmp(ext, ".mkv") || !strcasecmp(ext, ".mov")) return 2;
    if (!strcasecmp(ext, ".mp3") || !strcasecmp(ext, ".flac") || !strcasecmp(ext, ".wav")) return 4;
    return 0;
}

static int connect_tcp(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    tune_socket(fd);
    set_sock_timeout(fd, 20);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void set_xfer_err(const char *tid, const char *err) {
    pthread_mutex_lock(&g_lock);
    transfer_t *t = find_transfer_locked(tid);
    if (t) { snprintf(t->status, sizeof(t->status), "failed"); snprintf(t->error, sizeof(t->error), "%s", err); }
    pthread_mutex_unlock(&g_lock);
    write_state();
}

static void *send_worker(void *arg) {
    send_arg_t *sa = arg;
    int fd = connect_tcp(sa->peer.ip, sa->peer.port);
    if (fd < 0) {
        scan_peers_once();
        pthread_mutex_lock(&g_lock);
        for (int i = 0; i < g_peer_count; i++) {
            if (strcmp(g_peers[i].id, sa->peer.id) == 0) { sa->peer = g_peers[i]; break; }
        }
        pthread_mutex_unlock(&g_lock);
        fd = connect_tcp(sa->peer.ip, sa->peer.port);
    }
    if (fd < 0) {
        set_xfer_err(sa->tid, "Connection refused");
        free(sa);
        return NULL;
    }

    buf_t raw, dec, pt_tmp, enc_tmp, qs_tmp, ep;
    buf_init(&raw); buf_init(&dec); buf_init(&pt_tmp); buf_init(&enc_tmp); buf_init(&qs_tmp); buf_init(&ep);
    ukey2_t ukey;
    ukey2_init(&ukey);

    char dev_name[128];
    pthread_mutex_lock(&g_lock);
    snprintf(dev_name, sizeof(dev_name), "%s", g_device_name);
    pthread_mutex_unlock(&g_lock);

    encode_endpoint_info(&ep, dev_name, 3, true);
    build_conn_req(&qs_tmp, g_endpoint_id, dev_name, ep.data, ep.len);
    if (!write_frame(fd, qs_tmp.data, qs_tmp.len)) { set_xfer_err(sa->tid, "Send CONNECTION_REQUEST failed"); goto cleanup; }

    /* UKEY2 Client */
    buf_t cf_inner, cf_raw, ci_inner, cc;
    buf_init(&cf_inner); buf_init(&cf_raw); buf_init(&ci_inner); buf_init(&cc);
    pb_field_bytes(&cf_inner, 1, ukey.pub_proto.data, ukey.pub_proto.len);
    pb_field_varint(&cf_raw, 1, 4);
    pb_field_bytes(&cf_raw, 2, cf_inner.data, cf_inner.len);

    uint8_t commit[64], crnd[32];
    SHA512(cf_raw.data, cf_raw.len, commit);
    RAND_bytes(crnd, 32);
    pb_field_varint(&cc, 1, 100);
    pb_field_bytes(&cc, 2, commit, 64);
    pb_field_varint(&ci_inner, 1, 1);
    pb_field_bytes(&ci_inner, 2, crnd, 32);
    pb_field_bytes(&ci_inner, 3, cc.data, cc.len);
    pb_field_str(&ci_inner, 4, "AES_256_CBC-HMAC_SHA256");
    pb_field_varint(&ukey.client_init_raw, 1, 2);
    pb_field_bytes(&ukey.client_init_raw, 2, ci_inner.data, ci_inner.len);
    buf_free(&cf_inner); buf_free(&ci_inner); buf_free(&cc);

    if (!write_frame(fd, ukey.client_init_raw.data, ukey.client_init_raw.len) ||
        !read_frame(fd, &ukey.server_init_raw)) {
        buf_free(&cf_raw); set_xfer_err(sa->tid, "UKEY2 handshake failed"); goto cleanup;
    }
    const uint8_t *si_p = NULL, *peer_gpk = NULL; size_t si_l = 0, peer_gpk_l = 0;
    if (!pb_find_bytes(ukey.server_init_raw.data, ukey.server_init_raw.len, 2, &si_p, &si_l) ||
        !pb_find_bytes(si_p, si_l, 4, &peer_gpk, &peer_gpk_l) ||
        !ukey2_derive(&ukey, peer_gpk, peer_gpk_l, true)) {
        buf_free(&cf_raw); set_xfer_err(sa->tid, "UKEY2 key derivation failed"); goto cleanup;
    }
    bool cf_ok = write_frame(fd, cf_raw.data, cf_raw.len);
    buf_free(&cf_raw);
    if (!cf_ok) { set_xfer_err(sa->tid, "Send CLIENT_FINISH failed"); goto cleanup; }

    pthread_mutex_lock(&g_lock);
    transfer_t *t = find_transfer_locked(sa->tid);
    if (t) snprintf(t->pin, sizeof(t->pin), "%s", ukey.auth_string);
    pthread_mutex_unlock(&g_lock);
    write_state();

    build_conn_resp(&qs_tmp, 0);
    if (!write_frame(fd, qs_tmp.data, qs_tmp.len) || !read_frame(fd, &raw)) {
        set_xfer_err(sa->tid, "CONNECTION_RESPONSE failed"); goto cleanup;
    }

    int64_t pid_cnt = 100000 + (rand() % 800000);
    build_qs_pke(&qs_tmp);
    if (!send_qs_bytes(fd, &ukey, &qs_tmp, pid_cnt++, &pt_tmp, &enc_tmp)) {
        set_xfer_err(sa->tid, "Send PKE failed"); goto cleanup;
    }

    int64_t file_pids[MAX_FILES_PER_XFER];
    for (int i = 0; i < sa->file_count; i++) file_pids[i] = pid_cnt++;

    set_sock_timeout(fd, 120);
    bool intro_sent = false, accepted = false;
    buf_t qs_accum; buf_init(&qs_accum);
    int64_t accum_id = -1;
    while (true) {
        const uint8_t *v1_p = NULL; size_t v1_l = 0; uint64_t v1_t = 0;
        if (!recv_enc_v1(fd, &ukey, &raw, &dec, &qs_tmp, &enc_tmp, &v1_p, &v1_l, &v1_t)) {
            buf_free(&qs_accum); set_xfer_err(sa->tid, "Connection closed"); goto cleanup;
        }
        if (v1_t == 6) { buf_free(&qs_accum); set_xfer_err(sa->tid, "Peer disconnected"); goto cleanup; }
        if (v1_t != 3) continue;
        const uint8_t *pt_p = NULL, *hdr_p = NULL, *ch_p = NULL;
        size_t pt_l = 0, hdr_l = 0, ch_l = 0;
        if (!pb_find_bytes(v1_p, v1_l, 4, &pt_p, &pt_l)) continue;
        uint64_t pkt_t = 0; pb_find_varint(pt_p, pt_l, 1, &pkt_t);
        if (pkt_t != 1) continue;
        if (!pb_find_bytes(pt_p, pt_l, 2, &hdr_p, &hdr_l) || !pb_find_bytes(pt_p, pt_l, 3, &ch_p, &ch_l)) continue;
        uint64_t pl_id = 0, pl_type = 0, flags = 0;
        pb_find_varint(hdr_p, hdr_l, 1, &pl_id);
        pb_find_varint(hdr_p, hdr_l, 2, &pl_type);
        if (pl_type != 1) continue;
        pb_find_varint(ch_p, ch_l, 1, &flags);
        const uint8_t *dp = NULL; size_t dl = 0;
        if (pb_find_bytes(ch_p, ch_l, 3, &dp, &dl) && dl > 0) {
            if (accum_id != (int64_t)pl_id) { qs_accum.len = 0; accum_id = (int64_t)pl_id; }
            buf_push(&qs_accum, dp, dl);
        }
        if ((flags & 1) == 0 || qs_accum.len == 0) continue;

        const uint8_t *qv1_p = NULL; size_t qv1_l = 0; uint64_t qtype = 0;
        if (pb_find_bytes(qs_accum.data, qs_accum.len, 2, &qv1_p, &qv1_l)) {
            pb_find_varint(qv1_p, qv1_l, 1, &qtype);
            if (qtype == 3) { /* PKE */
                build_qs_pkr(&qs_tmp, 3);
                send_qs_bytes(fd, &ukey, &qs_tmp, pid_cnt++, &pt_tmp, &enc_tmp);
            } else if (qtype == 4 && !intro_sent) { /* PKR -> send INTRODUCTION */
                buf_t intro; buf_init(&intro);
                for (int i = 0; i < sa->file_count; i++) {
                    const char *base = strrchr(sa->paths[i], '/');
                    base = base ? base + 1 : sa->paths[i];
                    buf_t fm; buf_init(&fm);
                    pb_field_str(&fm, 1, base);
                    pb_field_varint(&fm, 2, (uint64_t)guess_file_type(base));
                    pb_field_varint(&fm, 3, (uint64_t)file_pids[i]);
                    pb_field_varint(&fm, 4, (uint64_t)sa->sizes[i]);
                    pb_field_str(&fm, 5, "application/octet-stream");
                    pb_field_varint(&fm, 6, (uint64_t)(file_pids[i] ^ (i + 1)));
                    pb_field_bytes(&intro, 1, fm.data, fm.len);
                    buf_free(&fm);
                }
                buf_t iv1; buf_init(&iv1);
                pb_field_varint(&iv1, 1, 1);
                pb_field_bytes(&iv1, 2, intro.data, intro.len);
                qs_tmp.len = 0;
                pb_field_varint(&qs_tmp, 1, 1);
                pb_field_bytes(&qs_tmp, 2, iv1.data, iv1.len);
                buf_free(&intro); buf_free(&iv1);
                send_qs_bytes(fd, &ukey, &qs_tmp, pid_cnt++, &pt_tmp, &enc_tmp);
                intro_sent = true;
                pthread_mutex_lock(&g_lock);
                t = find_transfer_locked(sa->tid);
                if (t) snprintf(t->status, sizeof(t->status), "waiting_accept");
                pthread_mutex_unlock(&g_lock);
                write_state();
            } else if (qtype == 2) { /* RESPONSE */
                const uint8_t *rp = NULL; size_t rl = 0; uint64_t st = 0;
                if (pb_find_bytes(qv1_p, qv1_l, 3, &rp, &rl)) pb_find_varint(rp, rl, 1, &st);
                accepted = (st == 1);
                qs_accum.len = 0;
                break;
            } else if (qtype == 6) {
                accepted = false;
                qs_accum.len = 0;
                break;
            }
        }
        qs_accum.len = 0;
    }
    buf_free(&qs_accum);

    if (!accepted) {
        pthread_mutex_lock(&g_lock);
        t = find_transfer_locked(sa->tid);
        if (t) snprintf(t->status, sizeof(t->status), "rejected");
        pthread_mutex_unlock(&g_lock);
        write_state();
        goto cleanup;
    }

    pthread_mutex_lock(&g_lock);
    t = find_transfer_locked(sa->tid);
    if (t) snprintf(t->status, sizeof(t->status), "transferring");
    pthread_mutex_unlock(&g_lock);
    write_state();

    uint8_t *chunk_buf = malloc(CHUNK_SIZE);
    int64_t sent_total = 0;
    double last_upd = now_sec();
    for (int i = 0; i < sa->file_count; i++) {
        FILE *fh = fopen(sa->paths[i], "rb");
        if (!fh) { free(chunk_buf); set_xfer_err(sa->tid, "Cannot open file"); goto cleanup; }
        int64_t off = 0, fsz = sa->sizes[i];
        while (off < fsz) {
            size_t rd = fread(chunk_buf, 1, CHUNK_SIZE, fh);
            if (rd == 0) break;
            build_payload_transfer(&pt_tmp, file_pids[i], 2, fsz, off, chunk_buf, rd, 0);
            if (!send_enc_frame(fd, &ukey, &pt_tmp, &enc_tmp)) {
                fclose(fh); free(chunk_buf); set_xfer_err(sa->tid, "Send chunk failed"); goto cleanup;
            }
            off += (int64_t)rd;
            sent_total += (int64_t)rd;
            double now = now_sec();
            if (now - last_upd > 0.25) {
                last_upd = now;
                pthread_mutex_lock(&g_lock);
                t = find_transfer_locked(sa->tid);
                if (t) {
                    t->transferred_bytes = sent_total;
                    t->progress = sa->total_bytes > 0 ? (double)sent_total / (double)sa->total_bytes : 1.0;
                }
                pthread_mutex_unlock(&g_lock);
                write_state();
            }
        }
        fclose(fh);
        build_payload_transfer(&pt_tmp, file_pids[i], 2, fsz, off, NULL, 0, 1);
        if (!send_enc_frame(fd, &ukey, &pt_tmp, &enc_tmp)) {
            free(chunk_buf); set_xfer_err(sa->tid, "Send LAST_CHUNK failed"); goto cleanup;
        }
    }
    free(chunk_buf);

    pthread_mutex_lock(&g_lock);
    t = find_transfer_locked(sa->tid);
    if (t) { t->transferred_bytes = sa->total_bytes; t->progress = 1.0; snprintf(t->status, sizeof(t->status), "completed"); }
    pthread_mutex_unlock(&g_lock);
    write_state();

    char nbody[256];
    snprintf(nbody, sizeof(nbody), "已发送至 %s", sa->peer.name);
    notify_user("Quick Share 发送完成", nbody);

cleanup:
    ukey2_free(&ukey);
    buf_free(&raw); buf_free(&dec); buf_free(&pt_tmp); buf_free(&enc_tmp); buf_free(&qs_tmp); buf_free(&ep);
    close(fd);
    free(sa);
    return NULL;
}

/* ---------- IPC Server ---------- */
static void handle_ipc(int cfd) {
    char req[16384];
    ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
    if (n <= 0) { close(cfd); return; }
    req[n] = '\0';

    char cmd[64] = {0};
    json_get_str(req, "cmd", cmd, sizeof(cmd));
    char resp[512] = "{\"ok\":true}";

    if (strcmp(cmd, "set_visibility") == 0) {
        bool v = true; json_get_bool(req, "visible", &v);
        pthread_mutex_lock(&g_lock); g_visible = v; save_config_locked(); pthread_mutex_unlock(&g_lock);
        restart_mdns_publish(); write_state();
    } else if (strcmp(cmd, "set_name") == 0) {
        char nm[128] = {0};
        if (json_get_str(req, "name", nm, sizeof(nm)) && nm[0]) {
            pthread_mutex_lock(&g_lock); snprintf(g_device_name, sizeof(g_device_name), "%.64s", nm);
            save_config_locked(); pthread_mutex_unlock(&g_lock);
            restart_mdns_publish(); write_state();
        } else snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"名称不能为空\"}");
    } else if (strcmp(cmd, "set_download_dir") == 0) {
        char d[512] = {0};
        if (json_get_str(req, "dir", d, sizeof(d)) && d[0]) {
            ensure_dir(d);
            pthread_mutex_lock(&g_lock); snprintf(g_download_dir, sizeof(g_download_dir), "%s", d);
            save_config_locked(); pthread_mutex_unlock(&g_lock);
            write_state();
        }
    } else if (strcmp(cmd, "scan") == 0) {
        scan_peers_once();
    } else if (strcmp(cmd, "accept") == 0 || strcmp(cmd, "reject") == 0) {
        char tid[32] = {0};
        json_get_str(req, "transfer_id", tid, sizeof(tid));
        bool ok = false;
        pthread_mutex_lock(&g_lock);
        transfer_t *t = find_transfer_locked(tid);
        if (t && t->has_decision) {
            t->decided = true;
            t->accepted = (strcmp(cmd, "accept") == 0);
            pthread_cond_signal(&t->cond);
            ok = true;
        }
        pthread_mutex_unlock(&g_lock);
        if (!ok) snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"未找到待确认的传输\"}");
    } else if (strcmp(cmd, "clear_history") == 0) {
        pthread_mutex_lock(&g_lock);
        int w = 0;
        for (int i = 0; i < g_transfer_count; i++) {
            const char *st = g_transfers[i].status;
            if (!strcmp(st, "pending_accept") || !strcmp(st, "connecting") ||
                !strcmp(st, "waiting_accept") || !strcmp(st, "transferring")) {
                if (w != i) g_transfers[w] = g_transfers[i];
                w++;
            }
        }
        g_transfer_count = w;
        pthread_mutex_unlock(&g_lock);
        write_state();
    } else if (strcmp(cmd, "send") == 0) {
        char pid[32] = {0};
        json_get_str(req, "peer_id", pid, sizeof(pid));
        send_arg_t *sa = calloc(1, sizeof(send_arg_t));
        bool found_peer = false;
        pthread_mutex_lock(&g_lock);
        for (int i = 0; i < g_peer_count; i++) {
            if (strcmp(g_peers[i].id, pid) == 0) { sa->peer = g_peers[i]; found_peer = true; break; }
        }
        pthread_mutex_unlock(&g_lock);
        if (!found_peer) {
            free(sa);
            snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"未找到设备\"}");
        } else {
            /* parse "files": ["...","..."] */
            const char *fp = strstr(req, "\"files\"");
            if (fp) fp = strchr(fp, '[');
            while (fp && *fp && *fp != ']' && sa->file_count < MAX_FILES_PER_XFER) {
                const char *q1 = strchr(fp, '"');
                if (!q1) break;
                q1++;
                char path[512]; size_t j = 0;
                while (*q1 && *q1 != '"' && j + 1 < sizeof(path)) {
                    if (*q1 == '\\' && q1[1]) q1++;
                    path[j++] = *q1++;
                }
                path[j] = '\0';
                struct stat st;
                if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
                    snprintf(sa->paths[sa->file_count], 512, "%s", path);
                    sa->sizes[sa->file_count] = st.st_size;
                    sa->total_bytes += st.st_size;
                    sa->file_count++;
                }
                fp = *q1 ? q1 + 1 : q1;
            }
            if (sa->file_count == 0) {
                free(sa);
                snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"未选择有效文件\"}");
            } else {
                pthread_mutex_lock(&g_lock);
                transfer_t *t = alloc_transfer_locked("outgoing", sa->peer.name);
                snprintf(sa->tid, sizeof(sa->tid), "%s", t->id);
                t->file_count = sa->file_count;
                for (int i = 0; i < sa->file_count; i++) {
                    const char *b = strrchr(sa->paths[i], '/');
                    snprintf(t->file_names[i], 256, "%s", b ? b + 1 : sa->paths[i]);
                }
                t->total_bytes = sa->total_bytes;
                snprintf(t->status, sizeof(t->status), "connecting");
                pthread_mutex_unlock(&g_lock);
                write_state();
                snprintf(resp, sizeof(resp), "{\"ok\":true,\"transfer_id\":\"%s\"}", sa->tid);
                pthread_t th;
                pthread_create(&th, NULL, send_worker, sa);
                pthread_detach(th);
            }
        }
    } else {
        snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"Unknown cmd\"}");
    }

    send_all(cfd, resp, strlen(resp));
    close(cfd);
}

static void *ipc_thread(void *arg) {
    (void)arg;
    unlink(g_sock_path);
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sun = {0};
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", g_sock_path);
    if (bind(sfd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(sfd, 16) != 0) {
        close(sfd); return NULL;
    }
    set_sock_timeout(sfd, 1);
    while (!g_stop) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd >= 0) handle_ipc(cfd);
    }
    close(sfd);
    unlink(g_sock_path);
    return NULL;
}

static void *browse_thread(void *arg) {
    (void)arg;
    while (!g_stop) {
        scan_peers_once();
        for (int i = 0; i < 16 && !g_stop; i++) usleep(500000);
    }
    return NULL;
}

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
    if (g_listen_fd >= 0) shutdown(g_listen_fd, SHUT_RDWR);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    srand((unsigned)time(NULL) ^ (unsigned)getpid());

    const char alnum[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    for (int i = 0; i < 4; i++) g_endpoint_id[i] = alnum[rand() % 62];
    g_endpoint_id[4] = '\0';

    uint8_t svc_raw[10] = {0x23, (uint8_t)g_endpoint_id[0], (uint8_t)g_endpoint_id[1],
                           (uint8_t)g_endpoint_id[2], (uint8_t)g_endpoint_id[3],
                           0xfc, 0x9f, 0x5e, 0x00, 0x00};
    b64url_encode(svc_raw, 10, g_service_name);

    load_config();

    g_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    int want_port = g_port > 0 ? g_port : DEFAULT_PORT;
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = INADDR_ANY;
    sa.sin_port = htons((uint16_t)want_port);
    if (bind(g_listen_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        sa.sin_port = 0;
        if (bind(g_listen_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) return 1;
    }
    if (listen(g_listen_fd, 16) != 0) return 1;
    socklen_t sl = sizeof(sa);
    getsockname(g_listen_fd, (struct sockaddr *)&sa, &sl);
    g_port = ntohs(sa.sin_port);

    restart_mdns_publish();
    write_state();

    pthread_t th_ipc, th_br;
    pthread_create(&th_ipc, NULL, ipc_thread, NULL);
    pthread_create(&th_br, NULL, browse_thread, NULL);

    set_sock_timeout(g_listen_fd, 1);
    while (!g_stop) {
        struct sockaddr_in cli;
        socklen_t cl = sizeof(cli);
        int cfd = accept(g_listen_fd, (struct sockaddr *)&cli, &cl);
        if (cfd >= 0) {
            inc_arg_t *ia = malloc(sizeof(inc_arg_t));
            ia->fd = cfd;
            inet_ntop(AF_INET, &cli.sin_addr, ia->ip, sizeof(ia->ip));
            pthread_t th;
            pthread_create(&th, NULL, incoming_worker, ia);
            pthread_detach(th);
        }
    }

    pthread_join(th_ipc, NULL);
    pthread_join(th_br, NULL);
    if (g_avahi_pid > 0) { kill(g_avahi_pid, SIGTERM); waitpid(g_avahi_pid, NULL, 0); }
    close(g_listen_fd);
    return 0;
}
