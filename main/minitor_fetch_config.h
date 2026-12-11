#ifndef MINITOR_FETCH_CONFIG_H
#define MINITOR_FETCH_CONFIG_H

/* Tor dir-spec allows up to 92 digests per /tor/micro/d/ URL.
 * 90 digests keeps URL < 4 KB and compressed .z response ~10 KB. */
#ifndef MINITOR_MICRODESC_BATCH_SIZE
#define MINITOR_MICRODESC_BATCH_SIZE 90
#endif

/* Number of concurrent HTTP sockets during /tor/micro/d/ fetch.
 * All sockets share ONE 32 KB inflate dictionary to minimize SRAM usage. */
#ifndef MINITOR_MICRODESC_CONCURRENCY
#define MINITOR_MICRODESC_CONCURRENCY 2
#endif

/* Per-socket timeouts (seconds). Prevents permanent recv() hangs. */
#ifndef MINITOR_CONSENSUS_TIMEOUT_SECONDS
#define MINITOR_CONSENSUS_TIMEOUT_SECONDS 25
#endif

#ifndef MINITOR_DESCRIPTOR_TIMEOUT_SECONDS
#define MINITOR_DESCRIPTOR_TIMEOUT_SECONDS 15
#endif

/* Streaming Top-K per (period, replica) hs_index.
 * Must be >= 2 * hsdir_spread_store (2 * 4 = 8) so replica-1/replica-2
 * deduplication and ring wrap-around are 100% bit-for-bit identical to full ring. */
#ifndef MINITOR_TOP_K_PER_INDEX
#define MINITOR_TOP_K_PER_INDEX 8
#endif

/* Fast/Guard relay pool stored in /spiffs/fast_list. */
#ifndef MINITOR_FAST_POOL_LIMIT
#define MINITOR_FAST_POOL_LIMIT 48
#endif
#ifndef MINITOR_GUARD_POOL_RESERVE
#define MINITOR_GUARD_POOL_RESERVE 24
#endif

/* Minimum percentage of consensus HSDir microdescriptors required to commit. */
#ifndef MINITOR_MIN_COVERAGE_PERCENT
#define MINITOR_MIN_COVERAGE_PERCENT 98
#endif

/* Max authority rotations per microdesc batch before accepting partial loss. */
#ifndef MINITOR_BATCH_MAX_ATTEMPTS
#define MINITOR_BATCH_MAX_ATTEMPTS 4
#endif

/* Default path where vanity/service keys live so Streaming Top-K can derive
 * blinded public keys before downloading microdescriptors. */
#ifndef MINITOR_SERVICE_KEY_DIR
#define MINITOR_SERVICE_KEY_DIR FILESYSTEM_PREFIX "my_onion"
#endif

#endif
