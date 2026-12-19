// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// One-shot JSON adapter for OpenSSL's SLH-DSA EVP interface.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <json-c/json.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

// An owned protocol field, including its length for binary messages and contexts.
typedef struct {
    unsigned char *data;
    size_t len;
} bytes;

// Unexpected adapter or provider errors fail the batch.
static _Noreturn void fail(const char *operation) {
    fprintf(stderr, "OpenSSL adapter: %s\n", operation);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

// Decode a hex field, preserving the empty octet string. An absent optional field decodes as empty.
static bytes field(json_object *request, const char *name, int required) {
    json_object *value = json_object_object_get(request, name);
    if (!value && !required) {
        bytes empty = {OPENSSL_malloc(1), 0};
        if (!empty.data) fail(name);
        return empty;
    }
    if (!json_object_is_type(value, json_type_string)) fail(name);
    size_t chars = (size_t)json_object_get_string_len(value);
    bytes result = {OPENSSL_malloc(chars / 2 + 1), chars / 2};
    if (!result.data || chars % 2) fail(name);
    if (chars && !OPENSSL_hexstr2buf_ex(result.data, chars / 2, &result.len,
                                        json_object_get_string(value), '\0')) fail(name);
    return result;
}

// Encode the provider's raw output in the lowercase protocol representation.
static json_object *hex(const unsigned char *data, size_t len) {
    static const char digits[] = "0123456789abcdef";
    char *text = OPENSSL_malloc(2 * len + 1);
    if (!text) fail("hex allocation");
    for (size_t i = 0; i < len; ++i) {
        text[2 * i] = digits[data[i] >> 4];
        text[2 * i + 1] = digits[data[i] & 15];
    }
    text[2 * len] = '\0';
    json_object *value = json_object_new_string(text);
    OPENSSL_free(text);
    return value;
}

// Export an encoded public or private key through the provider.
static json_object *export_key(EVP_PKEY *key, const char *name) {
    size_t len;
    if (!EVP_PKEY_get_octet_string_param(key, name, NULL, 0, &len)) fail(name);
    unsigned char *data = OPENSSL_malloc(len);
    if (!data || !EVP_PKEY_get_octet_string_param(key, name, data, len, &len)) fail(name);
    json_object *encoded = hex(data, len);
    OPENSSL_free(data);
    return encoded;
}

// The answer for a request that OpenSSL has no interface for.
static json_object *unsupported(const char *what) {
    json_object *answer = json_object_new_object();
    json_object_object_add(answer, "unsupported", json_object_new_string(what));
    return answer;
}

// Generate the key pair from SK.seed || SK.prf || PK.seed with the provider's test-only seed parameter,
// or from the provider's own random source when the request has no seed. Returns NULL when the
// provider refuses a seed that is not 3n bytes.
static EVP_PKEY *derive_key(const char *algorithm, size_t n, json_object *request) {
    int seeded = json_object_object_get(request, "seed") != NULL;
    bytes seed = field(request, "seed", 0);
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, seed.data, seed.len), OSSL_PARAM_END
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
    EVP_PKEY *key = NULL;
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0) fail("key generation init");
    if ((seeded && EVP_PKEY_CTX_set_params(ctx, params) <= 0) || EVP_PKEY_generate(ctx, &key) <= 0) {
        if (!seeded || seed.len == 3 * n) fail("key generation");
        ERR_clear_error();
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OPENSSL_free(seed.data);
    return key;
}

// Answer a key generation request with both encoded keys.
static json_object *keygen_request(const char *algorithm, size_t n, json_object *request) {
    EVP_PKEY *key = derive_key(algorithm, n, request);
    if (!key) return NULL;
    json_object *answer = json_object_new_object();
    json_object_object_add(answer, "pk", export_key(key, OSSL_PKEY_PARAM_PUB_KEY));
    json_object_object_add(answer, "sk", export_key(key, OSSL_PKEY_PARAM_PRIV_KEY));
    EVP_PKEY_free(key);
    return answer;
}

// Import an encoded secret key. Returns NULL when the provider rejects it.
static EVP_PKEY *import_key(const char *algorithm, json_object *request) {
    bytes sk = field(request, "sk", 1);
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, sk.data, sk.len), OSSL_PARAM_END
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
    EVP_PKEY *key = NULL;
    if (!ctx || EVP_PKEY_fromdata_init(ctx) <= 0) fail("secret key import init");
    if (EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) <= 0) {
        ERR_clear_error();
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OPENSSL_free(sk.data);
    return key;
}

// Derive or import the key and sign: deterministically, with the request's addrnd, or with addrnd
// from the provider's own random source.
static json_object *sign_request(const char *algorithm, size_t n, json_object *request, bytes msg,
                                 bytes ctx, int internal) {
    int seeded = json_object_object_get(request, "seed") != NULL;
    if (seeded == (json_object_object_get(request, "sk") != NULL)) fail("expected exactly one of seed and sk");
    EVP_PKEY *key = seeded ? derive_key(algorithm, n, request) : import_key(algorithm, request);
    if (!key) return NULL;

    // Encoding 1 is pure SLH-DSA. Encoding 0 signs the message as M' with slh_sign_internal.
    int deterministic = 1, encoding = !internal;
    bytes rnd = {0};
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx.data, ctx.len),
        OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encoding),
        OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic), OSSL_PARAM_END
    };
    json_object *rng = json_object_object_get(request, "rng");
    int supplied = json_object_object_get(request, "rnd") != NULL;
    if (rng && (supplied || strcmp(json_object_get_string(rng), "library"))) fail("expected rng \"library\" without rnd");
    if (supplied) {
        rnd = field(request, "rnd", 1);
        params[2] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, rnd.data, rnd.len);
    }
    // Hedged signing without test entropy draws addrnd from the provider's random source.
    if (rng) deterministic = 0;
    // Only a context over 255 bytes or addrnd that is not n bytes may be refused.
    int refusable = ctx.len > 255 || (supplied && rnd.len != n);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) fail("sign context allocation");
    json_object *answer = NULL;
    size_t len = 0;
    unsigned char *sig = NULL;
    if (EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, key, params) <= 0) {
        if (!refusable) fail("sign init");
        ERR_clear_error();
    } else if (EVP_DigestSign(md, NULL, &len, msg.data, msg.len) <= 0 || !(sig = OPENSSL_malloc(len)) ||
               EVP_DigestSign(md, sig, &len, msg.data, msg.len) <= 0) {
        if (!refusable) fail("sign");
        ERR_clear_error();
        OPENSSL_free(sig);
    } else {
        answer = json_object_new_object();
        json_object_object_add(answer, "pk", export_key(key, OSSL_PKEY_PARAM_PUB_KEY));
        json_object_object_add(answer, "sk", export_key(key, OSSL_PKEY_PARAM_PRIV_KEY));
        json_object_object_add(answer, "sig", hex(sig, len));
        OPENSSL_free(sig);
    }
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    OPENSSL_free(rnd.data);
    return answer;
}

// Import the supplied public key and return the provider's verification result.
static json_object *verify_request(const char *algorithm, size_t n, json_object *request, bytes msg,
                                   bytes ctx, int internal) {
    bytes pk = field(request, "pk", 1);
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, algorithm, NULL, pk.data, pk.len);
    OPENSSL_free(pk.data);
    if (!key) {
        if (pk.len == 2 * n) fail("public key import");
        ERR_clear_error();
        return json_object_new_boolean(0);
    }
    bytes sig = field(request, "sig", 1);
    int encoding = !internal;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx.data, ctx.len),
        OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encoding), OSSL_PARAM_END
    };
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) fail("verify context allocation");
    int valid = 0;
    if (EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, key, params) <= 0) {
        if (ctx.len <= 255) fail("verify init");
    } else {
        valid = EVP_DigestVerify(md, sig.data, sig.len, msg.data, msg.len);
        // A negative result is a provider error. Only a signature of the wrong length may cause one.
        if (valid < 0) {
            if (sig.len == (size_t)EVP_PKEY_get_size(key)) fail("verify");
            valid = 0;
        }
    }
    ERR_clear_error();
    OPENSSL_free(sig.data);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return json_object_new_boolean(valid);
}

// Process each operation in the requested parameter set's batch.
int main(int argc, char **argv) {
    if (argc != 2) fail("expected SLH-DSA parameter set");
    // OpenSSL names its algorithms as FIPS 205 does, for example SLH-DSA-SHA2-128s.
    const char *algorithm = argv[1];
    size_t n;
    if (strstr(algorithm, "-128")) n = 16;
    else if (strstr(algorithm, "-192")) n = 24;
    else if (strstr(algorithm, "-256")) n = 32;
    else fail("unknown SLH-DSA parameter set");
    EVP_SIGNATURE *fetched = EVP_SIGNATURE_fetch(NULL, algorithm, NULL);
    if (!fetched || strncmp(algorithm, "SLH-DSA-", 8)) fail("unknown SLH-DSA parameter set");
    EVP_SIGNATURE_free(fetched);

    json_object *requests = json_object_from_fd(STDIN_FILENO);
    if (!json_object_is_type(requests, json_type_array)) fail("expected request array");
    json_object *answers = json_object_new_array();
    for (size_t i = 0; i < json_object_array_length(requests); ++i) {
        json_object *request = json_object_array_get_idx(requests, i);
        const char *op = json_object_get_string(json_object_object_get(request, "op"));
        if (op && !strcmp(op, "keygen")) {
            json_object_array_add(answers, keygen_request(algorithm, n, request));
            continue;
        }
        const char *interface = json_object_get_string(json_object_object_get(request, "interface"));
        int internal = interface && !strcmp(interface, "internal");
        bytes msg = field(request, "message", 1), ctx = field(request, "context", 0);
        if (internal && ctx.len) fail("the internal interface takes no context");
        json_object *answer;
        // OpenSSL leaves HashSLH-DSA to the caller, who would pre-hash and sign through the internal interface.
        if (json_object_object_get(request, "ph")) answer = unsupported("HashSLH-DSA");
        else if (op && !strcmp(op, "sign")) answer = sign_request(algorithm, n, request, msg, ctx, internal);
        else if (op && !strcmp(op, "verify")) answer = verify_request(algorithm, n, request, msg, ctx, internal);
        else fail("unknown operation");
        json_object_array_add(answers, answer);
        OPENSSL_free(msg.data);
        OPENSSL_free(ctx.data);
    }
    puts(json_object_to_json_string_ext(answers, JSON_C_TO_STRING_PLAIN));
    json_object_put(answers);
    json_object_put(requests);
    return EXIT_SUCCESS;
}
