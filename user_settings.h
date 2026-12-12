/*
 * user_settings.h - Custom wolfSSL configuration for ESP32 Tor Onion Service
 *
 * This configuration enables all cryptographic algorithms required by Tor
 * (Minitor) including Ed25519, Curve25519, ChaCha20, Poly1305, SHA3, and SHA512,
 * while tuning memory and math operations for the ESP-WROOM-32 microcontroller.
 */

#ifndef WOLFSSL_USER_SETTINGS_H
#define WOLFSSL_USER_SETTINGS_H

#ifdef __cplusplus
extern "C" {
#endif

/* ====================================================================
   1. Platform & OS (ESP-IDF + FreeRTOS)
   ==================================================================== */
#if __has_include("sdkconfig.h")
    #include "sdkconfig.h"
#endif

#define WOLFSSL_ESPIDF
#define WOLFSSL_ESP32
#if !defined(CONFIG_IDF_TARGET_ESP32C3)
    #define WOLFSSL_ESPWROOM32
#endif
#define FREERTOS

/* Disable problematic ESP32 hardware crypto accelerators (use pure portable C) */
#define NO_ESP32_CRYPT
#define NO_ESP32WROOM32_CRYPT
#define NO_WOLFSSL_ESP32_CRYPT
#define NO_WOLFSSL_ESP32WROOM32_CRYPT
#define NO_WOLFSSL_ESP32_CRYPT_HASH
#define NO_WOLFSSL_ESP32WROOM32_CRYPT_HASH
#define NO_WOLFSSL_ESP32_CRYPT_AES
#define NO_WOLFSSL_ESP32WROOM32_CRYPT_AES
#define NO_WOLFSSL_ESP32_CRYPT_RSA_PRI
#define NO_WOLFSSL_ESP32WROOM32_CRYPT_RSA_PRI

/* Hardware Random Generator */
#define NO_DEV_RANDOM
#include <esp_system.h>
#if __has_include("esp_random.h")
    #include "esp_random.h"
#endif

static inline int esp32_tor_random_seed(unsigned char *output, unsigned int sz) {
    esp_fill_random(output, sz);
    return 0;
}
#define CUSTOM_RAND_GENERATE_BLOCK esp32_tor_random_seed
#define WC_RESEED_INTERVAL 1000000

/* Stack & Memory Optimization */
#define WOLFSSL_SMALL_STACK
#define SMALL_SESSION_CACHE
#define NO_FILESYSTEM
#define NO_WRITEV

/* Fast Math Implementation */
#define USE_FAST_MATH
#define TFM_TIMING_RESISTANT
#define WC_RSA_BLINDING
#define ECC_TIMING_RESISTANT

/* ====================================================================
   2. Tor (Minitor) Cryptographic Requirements
   ==================================================================== */
/* OpenSSL compatibility functions & RSA key generation (Required by Minitor) */
#define OPENSSL_EXTRA
#define WOLFSSL_KEY_GEN
#define WOLFSSL_CERT_GEN
#define WOLFSSL_DER_TO_PEM
#define WOLFSSL_PEM_TO_DER
#define HAVE_SECRET_CALLBACK

/* Ed25519 (for Tor v3 hidden services & descriptor signing) */
#define HAVE_ED25519
#define ED25519_SMALL

/* Curve25519 (for Tor circuit key exchange / ntor handshake) */
#define HAVE_CURVE25519
#define CURVED25519_SMALL

/* Hashing */
#define WOLFSSL_SHA512
#define WOLFSSL_SHA384
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE256
#define WOLFSSL_BASE64_ENCODE

/* Symmetric Ciphers & MAC */
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_HKDF
#define HAVE_AESGCM
#define WOLFSSL_AES_COUNTER
#define WOLFSSL_AES_DIRECT
#define GCM_SMALL

/* TLS & Elliptic Curves */
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_ECC
#define ECC_SHAMIR
#define HAVE_HASHDRBG

/* ====================================================================
   3. Disable Unused Heavy Features (Saves Flash & RAM)
   ==================================================================== */
#define NO_OLD_TLS
#define NO_RC4
#define NO_MD4
#define NO_DSA
#define NO_HC128
#define NO_RABBIT
#define NO_PSK
#define NO_PWDBASED

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_USER_SETTINGS_H */
