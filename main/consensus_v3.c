/*
 * Minitor v3 Consensus & Microdescriptor Fetcher
 *
 * Replaces legacy full-consensus + /tor/server/d/ (3-relay) fetching with:
 *   1. Compressed microdescriptor consensus (/tor/status-vote/current/consensus-microdesc.z)
 *   2. Compressed batched microdescriptors (/tor/micro/d/<90>.z) with SHA-256 verification
 *   3. Streaming Top-K HSDir Hash Ring in RAM (100% bit-for-bit identical to full Tor v3 ring,
 *      writing ~6 KB instead of ~1.2 MB to SPIFFS)
 *   4. Per-socket timeouts + automatic rotation across all 9 active 2026 Tor authorities
 *   5. Single shared 32 KB inflate dictionary (ESP32 ROM miniz / POSIX zlib) freed before TLS
 *
 * License: GPL-2.0-or-later (matching Minitor).
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef ESP_PLATFORM
  #include "esp_system.h"
  #include "lwip/sockets.h"
  #include "lwip/inet.h"
#else
  #include <arpa/inet.h>
  #include <netinet/in.h>
  #include <poll.h>
  #include <sys/socket.h>
#endif

#include "../include/config.h"
#include "../include/minitor_fetch_config.h"
#include "../include/minitor_inflate.h"
#include "../h/port.h"

#include "wolfssl/wolfcrypt/ed25519.h"
#include "wolfssl/wolfcrypt/sha256.h"
#include "wolfssl/wolfcrypt/sha3.h"

#include "../h/constants.h"
#include "../h/consensus.h"
#include "../h/encoding.h"
#include "../h/models/relay.h"
#include "../h/onion_service.h"

/* Required Minitor globals */
MinitorMutex fastest_cache_mutex;
int hsdir_tree_occupied = 1;

/* Optional external callback for host equivalence tests (captures full ring). */
typedef void (*minitor_v3_full_ring_cb_t)(const OnionRelay* relay);
minitor_v3_full_ring_cb_t g_minitor_v3_full_ring_cb = NULL;

/* Compact 60-byte relay reference staged during consensus streaming */
typedef struct __attribute__((packed)) {
  uint8_t identity[ID_LENGTH];   /* 20 bytes RSA identity */
  uint8_t m_digest[32];          /* 32 bytes SHA-256 microdesc digest */
  uint32_t address;              /* IPv4 network byte order */
  uint16_t or_port;
  uint16_t dir_port;
  uint8_t flags;                 /* bit0=hsdir, bit1=suitable, bit2=guard, bit3=exit, bit4=dircache */
} MicroRelayRef;

#define MREF_HSDIR    (1u << 0)
#define MREF_SUITABLE (1u << 1)
#define MREF_GUARD    (1u << 2)
#define MREF_EXIT     (1u << 3)
#define MREF_DIRCACHE (1u << 4)

/* Top-K bucket sorted ASCENDING by 32-byte hash (keeps K smallest) */
typedef struct {
  OnionRelay entries[MINITOR_TOP_K_PER_INDEX];
  int count;
} TopKBucket;

typedef struct {
  int enabled;
  uint8_t hs_index[2][2][H_LENGTH];      /* [period 0..1][replica 0..1][32] */
  TopKBucket greater[2][2];              /* K smallest id_hash > hs_index */
  TopKBucket least[2];                   /* K globally smallest id_hash (wrap-around) */
} StreamingTopKRing;

typedef struct {
  OnionRelay guards[MINITOR_GUARD_POOL_RESERVE];
  int guard_count;
  uint32_t guard_seen;
  OnionRelay middles[MINITOR_FAST_POOL_LIMIT - MINITOR_GUARD_POOL_RESERVE];
  int middle_count;
  uint32_t middle_seen;
} FastRelayPool;

/* Compatibility stubs for port.c references */
void v_handle_relay_fetch(void* pv_parameters)
{
  (void)pv_parameters;
  MINITOR_TASK_DELETE(NULL);
}

void v_handle_crypto_and_insert(void* pv_parameters)
{
  (void)pv_parameters;
  MINITOR_TASK_DELETE(NULL);
}

/* ============================================================================
 * Utilities: Base64, Dates, Tor v3 Hashes, Authority Rotation
 * ============================================================================ */

static const char B64_ALPHA[] =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int d_b64_encode_nopad(char* out, const uint8_t* in, size_t in_len)
{
  size_t i = 0, o = 0;
  while (i + 3 <= in_len) {
    uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
    out[o++] = B64_ALPHA[(v >> 18) & 63];
    out[o++] = B64_ALPHA[(v >> 12) & 63];
    out[o++] = B64_ALPHA[(v >> 6) & 63];
    out[o++] = B64_ALPHA[v & 63];
    i += 3;
  }
  if (i < in_len) {
    uint32_t v = (uint32_t)in[i] << 16;
    if (i + 1 < in_len) v |= (uint32_t)in[i + 1] << 8;
    out[o++] = B64_ALPHA[(v >> 18) & 63];
    out[o++] = B64_ALPHA[(v >> 12) & 63];
    if (i + 1 < in_len) out[o++] = B64_ALPHA[(v >> 6) & 63];
  }
  out[o] = 0;
  return (int)o;
}

static int d_b64_val(unsigned char c)
{
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

static int d_b64_decode_exact(uint8_t* out, const char* s, size_t len, size_t expected)
{
  size_t o = 0, i = 0;
  uint32_t buf = 0;
  int bits = 0;
  while (len > 0 && (s[len - 1] == '=' || s[len - 1] == '\r' || s[len - 1] == '\n' || s[len - 1] == ' '))
    --len;
  for (i = 0; i < len; ++i) {
    int v = d_b64_val((unsigned char)s[i]);
    if (v < 0) return -1;
    buf = (buf << 6) | (uint32_t)v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (o >= expected) return -1;
      out[o++] = (uint8_t)((buf >> bits) & 0xFF);
    }
  }
  return (o == expected) ? 0 : -1;
}

static time_t d_parse_date_string(const char* date_string)
{
  struct tm tmp_time;
  memset(&tmp_time, 0, sizeof(tmp_time));
  if (strlen(date_string) < 19) return 0;
  tmp_time.tm_year = atoi(date_string) - 1900;
  tmp_time.tm_mon  = atoi(date_string + 5) - 1;
  tmp_time.tm_mday = atoi(date_string + 8);
  tmp_time.tm_hour = atoi(date_string + 11);
  tmp_time.tm_min  = atoi(date_string + 14);
  tmp_time.tm_sec  = atoi(date_string + 17);
  return MINITOR_TIMEGM(&tmp_time);
}

static void v_put_be64(uint8_t out[8], uint64_t v)
{
  out[0] = (uint8_t)(v >> 56);
  out[1] = (uint8_t)(v >> 48);
  out[2] = (uint8_t)(v >> 40);
  out[3] = (uint8_t)(v >> 32);
  out[4] = (uint8_t)(v >> 24);
  out[5] = (uint8_t)(v >> 16);
  out[6] = (uint8_t)(v >> 8);
  out[7] = (uint8_t)(v);
}

static void v_get_id_hash(
  const uint8_t* identity_ed25519,
  uint8_t* id_hash,
  int time_period,
  int hsdir_interval,
  const uint8_t* srv
)
{
  uint8_t tmp8[8];
  wc_Sha3 sha3;
  wc_InitSha3_256(&sha3, NULL, INVALID_DEVID);
  wc_Sha3_256_Update(&sha3, (const unsigned char*)"node-idx", 8);
  wc_Sha3_256_Update(&sha3, identity_ed25519, H_LENGTH);
  wc_Sha3_256_Update(&sha3, srv, 32);
  v_put_be64(tmp8, (uint64_t)time_period);
  wc_Sha3_256_Update(&sha3, tmp8, 8);
  v_put_be64(tmp8, (uint64_t)hsdir_interval);
  wc_Sha3_256_Update(&sha3, tmp8, 8);
  wc_Sha3_256_Final(&sha3, id_hash);
  wc_Sha3_256_Free(&sha3);
}

int d_get_hs_time_period(time_t fresh_until, time_t valid_after, int hsdir_interval)
{
  time_t voting_interval = fresh_until - valid_after;
  int rotation_offset;
  time_t srv_start_time, tp_start_time;
  int time_period;

  if (voting_interval <= 0 || hsdir_interval <= 0) return 0;
  rotation_offset = (int)(SHARED_RANDOM_N_ROUNDS * voting_interval / 60);
  srv_start_time = valid_after - (((valid_after / voting_interval) %
                    (SHARED_RANDOM_N_ROUNDS * SHARED_RANDOM_N_PHASES)) * voting_interval);
  tp_start_time = (srv_start_time / 60 - rotation_offset + hsdir_interval) * 60;
  time_period = (int)((valid_after / 60 - rotation_offset) / hsdir_interval);

  if (valid_after < srv_start_time || valid_after >= tp_start_time) {
    time_period--;
  }
  return time_period;
}

static int d_parse_authority(int idx, struct sockaddr_in* dest_addr, char* ip_str, size_t ip_sz)
{
  const char* auth;
  const char* sp;
  const char* eq;
  size_t ip_len;

  if (tor_authorities_count <= 0) return -1;
  auth = tor_authorities[(unsigned)idx % (unsigned)tor_authorities_count];
  sp = strchr(auth, ' ');
  eq = strchr(auth, '=');
  if (!sp || !eq) return -1;
  ip_len = (size_t)(sp - auth);
  if (ip_len == 0 || ip_len >= ip_sz) return -1;

  memcpy(ip_str, auth, ip_len);
  ip_str[ip_len] = 0;

  memset(dest_addr, 0, sizeof(*dest_addr));
  dest_addr->sin_family = AF_INET;
  dest_addr->sin_addr.s_addr = inet_addr(ip_str);
  dest_addr->sin_port = htons((uint16_t)atoi(eq + 1));
  return 0;
}

static int d_open_http_socket(const struct sockaddr_in* dest_addr, int timeout_sec)
{
  int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
  struct timeval tv;
  if (fd < 0) return -1;
  tv.tv_sec = timeout_sec;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (connect(fd, (const struct sockaddr*)dest_addr, sizeof(*dest_addr)) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int d_send_all(int fd, const char* buf, size_t len)
{
  size_t sent = 0;
  while (sent < len) {
    ssize_t n = send(fd, buf + sent, len - sent, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    sent += (size_t)n;
  }
  return 0;
}

/* ============================================================================
 * Streaming Top-K Hash Ring (Bit-for-bit identical to full 5,400-relay scan)
 * ============================================================================ */

static int d_init_top_k_ring(StreamingTopKRing* ring, const NetworkConsensus* cons)
{
  char priv_path[128], pub_path[128];
  uint8_t priv_raw[ED25519_PRV_KEY_SIZE];
  uint8_t pub_raw[ED25519_PUB_KEY_SIZE];
  ed25519_key master_key;
  int fd, p, rep;

  memset(ring, 0, sizeof(*ring));

  snprintf(priv_path, sizeof(priv_path), "%s/private_key_ed25519", MINITOR_SERVICE_KEY_DIR);
  snprintf(pub_path, sizeof(pub_path), "%s/public_key_ed25519", MINITOR_SERVICE_KEY_DIR);

  fd = open(priv_path, O_RDONLY);
  if (fd < 0) {
    MINITOR_LOG(MINITOR_TAG, "[FETCH_V3] Cannot open %s (errno=%d)", priv_path, errno);
    return -1;
  }
  if (read(fd, priv_raw, ED25519_PRV_KEY_SIZE) != ED25519_PRV_KEY_SIZE) {
    close(fd);
    return -1;
  }
  close(fd);

  fd = open(pub_path, O_RDONLY);
  if (fd < 0) {
    MINITOR_LOG(MINITOR_TAG, "[FETCH_V3] Cannot open %s (errno=%d)", pub_path, errno);
    return -1;
  }
  if (read(fd, pub_raw, ED25519_PUB_KEY_SIZE) != ED25519_PUB_KEY_SIZE) {
    close(fd);
    return -1;
  }
  close(fd);

  wc_ed25519_init(&master_key);
  memcpy(master_key.k, priv_raw, ED25519_PRV_KEY_SIZE);
  memcpy(master_key.p, pub_raw, ED25519_PUB_KEY_SIZE);
  master_key.privKeySet = 1;
  master_key.pubKeySet = 1;
  master_key.expanded = 1;
  master_key.no_clamp = 1;

  for (p = 0; p < 2; ++p) {
    ed25519_key blinded;
    uint8_t blinded_pub[ED25519_PUB_KEY_SIZE];
    unsigned int pub_len = ED25519_PUB_KEY_SIZE;
    int tp = cons->time_period + p;

    wc_ed25519_init(&blinded);
    blinded.expanded = 1;
    blinded.no_clamp = 1;

    if (d_derive_blinded_key(&blinded, &master_key, tp, cons->hsdir_interval, NULL, 0) < 0 ||
        wc_ed25519_export_public(&blinded, blinded_pub, &pub_len) < 0 ||
        pub_len != ED25519_PUB_KEY_SIZE) {
      wc_ed25519_free(&blinded);
      wc_ed25519_free(&master_key);
      return -1;
    }
    wc_ed25519_free(&blinded);

    for (rep = 0; rep < 2; ++rep) {
      uint8_t tmp8[8];
      wc_Sha3 sha3;
      wc_InitSha3_256(&sha3, NULL, INVALID_DEVID);
      wc_Sha3_256_Update(&sha3, (const unsigned char*)"store-at-idx", 12);
      wc_Sha3_256_Update(&sha3, blinded_pub, ED25519_PUB_KEY_SIZE);
      v_put_be64(tmp8, (uint64_t)(rep + 1));
      wc_Sha3_256_Update(&sha3, tmp8, 8);
      v_put_be64(tmp8, (uint64_t)cons->hsdir_interval);
      wc_Sha3_256_Update(&sha3, tmp8, 8);
      v_put_be64(tmp8, (uint64_t)tp);
      wc_Sha3_256_Update(&sha3, tmp8, 8);
      wc_Sha3_256_Final(&sha3, ring->hs_index[p][rep]);
      wc_Sha3_256_Free(&sha3);
    }
  }

  wc_ed25519_free(&master_key);
  ring->enabled = 1;
  return 0;
}

static void v_topk_insert(TopKBucket* bucket, const OnionRelay* relay, int use_current)
{
  const uint8_t* h = use_current ? relay->id_hash : relay->id_hash_previous;
  int i, pos;

  /* Deduplicate by RSA identity */
  for (i = 0; i < bucket->count; ++i) {
    if (memcmp(bucket->entries[i].identity, relay->identity, ID_LENGTH) == 0) return;
  }

  /* Bucket is sorted ascending by hash; reject if full and >= largest entry */
  if (bucket->count == MINITOR_TOP_K_PER_INDEX) {
    const uint8_t* worst = use_current ? bucket->entries[bucket->count - 1].id_hash
                                       : bucket->entries[bucket->count - 1].id_hash_previous;
    if (memcmp(h, worst, H_LENGTH) >= 0) return;
  }

  /* Find insertion index */
  pos = 0;
  while (pos < bucket->count) {
    const uint8_t* cur = use_current ? bucket->entries[pos].id_hash
                                     : bucket->entries[pos].id_hash_previous;
    if (memcmp(h, cur, H_LENGTH) < 0) break;
    ++pos;
  }

  if (bucket->count < MINITOR_TOP_K_PER_INDEX) {
    bucket->count++;
  }
  for (i = bucket->count - 1; i > pos; --i) {
    bucket->entries[i] = bucket->entries[i - 1];
  }
  bucket->entries[pos] = *relay;
}

static void v_topk_feed_relay(StreamingTopKRing* ring, const OnionRelay* relay)
{
  int p, rep;
  if (!ring->enabled) return;

  for (p = 0; p < 2; ++p) {
    const uint8_t* h = (p == 1) ? relay->id_hash : relay->id_hash_previous;
    v_topk_insert(&ring->least[p], relay, p);
    for (rep = 0; rep < 2; ++rep) {
      if (memcmp(h, ring->hs_index[p][rep], H_LENGTH) > 0) {
        v_topk_insert(&ring->greater[p][rep], relay, p);
      }
    }
  }
}

static void v_fast_pool_feed(FastRelayPool* pool, const OnionRelay* relay)
{
  int cap_m = MINITOR_FAST_POOL_LIMIT - MINITOR_GUARD_POOL_RESERVE;
  if (!relay->suitable) return;

  if (relay->can_guard) {
    pool->guard_seen++;
    if (pool->guard_count < MINITOR_GUARD_POOL_RESERVE) {
      pool->guards[pool->guard_count++] = *relay;
    } else {
      uint32_t r = (uint32_t)MINITOR_RANDOM() % pool->guard_seen;
      if (r < (uint32_t)MINITOR_GUARD_POOL_RESERVE) {
        pool->guards[r] = *relay;
      }
    }
  } else {
    pool->middle_seen++;
    if (pool->middle_count < cap_m) {
      pool->middles[pool->middle_count++] = *relay;
    } else {
      uint32_t r = (uint32_t)MINITOR_RANDOM() % pool->middle_seen;
      if (r < (uint32_t)cap_m) {
        pool->middles[r] = *relay;
      }
    }
  }
}

/* ============================================================================
 * Phase 1B: Streaming consensus-microdesc.z Parser
 * ============================================================================ */

#define MREF_WRITE_BUF_CAP 64

typedef struct {
  NetworkConsensus* cons;
  int header_done;
  int stopped_relays;

  /* Line accumulation (256 B; long params line parsed token-by-token) */
  char line[256];
  int line_len;
  int in_params;
  char tok[64];
  int tok_len;

  /* Current relay being parsed */
  MicroRelayRef cur;
  int have_r;
  int have_m;

  /* Buffered writer to /spiffs/md_refs */
  int refs_fd;
  MicroRelayRef* write_buf;
  int write_count;

  /* Stats */
  int total_relays;
  int hsdir_count;
  int extra_fast_count;
  int saved_refs;
  int write_err;
} ConsensusStreamCtx;

static int d_flush_refs(ConsensusStreamCtx* c)
{
  if (c->write_count <= 0) return 0;
  ssize_t need = (ssize_t)((size_t)c->write_count * sizeof(MicroRelayRef));
  if (write(c->refs_fd, c->write_buf, (size_t)need) != need) {
    c->write_err = 1;
    return -1;
  }
  c->saved_refs += c->write_count;
  c->write_count = 0;
  return 0;
}

static int d_commit_parsed_relay(ConsensusStreamCtx* c)
{
  int keep = 0;
  if (!c->have_r || !c->have_m) {
    c->have_r = c->have_m = 0;
    return 0;
  }

  c->total_relays++;
  if (c->cur.flags & MREF_HSDIR) {
    c->hsdir_count++;
    keep = 1;
  } else if ((c->cur.flags & MREF_SUITABLE) && c->extra_fast_count < 32) {
    c->extra_fast_count++;
    keep = 1;
  }

  if (keep) {
    c->write_buf[c->write_count++] = c->cur;
    if (c->write_count == MREF_WRITE_BUF_CAP) {
      if (d_flush_refs(c) < 0) return -1;
    }
  }

  c->have_r = c->have_m = 0;
  return 0;
}

static void v_handle_param_token(NetworkConsensus* cons, const char* tok)
{
  if (strncmp(tok, "hsdir_interval=", 15) == 0) {
    int v = atoi(tok + 15);
    if (v >= 5 && v <= 14400) cons->hsdir_interval = (unsigned int)v;
  } else if (strncmp(tok, "hsdir_n_replicas=", 17) == 0) {
    int v = atoi(tok + 17);
    if (v >= 1 && v <= 4) cons->hsdir_n_replicas = (unsigned int)v;
  } else if (strncmp(tok, "hsdir_spread_store=", 19) == 0) {
    int v = atoi(tok + 19);
    if (v >= 1 && v <= 8) cons->hsdir_spread_store = (unsigned int)v;
  }
}

static bool b_has_flag(const char* line, const char* flag)
{
  size_t n = strlen(flag);
  const char* p = line + 2;
  while (*p) {
    if (strncmp(p, flag, n) == 0 && (p[n] == ' ' || p[n] == 0)) return true;
    p = strchr(p, ' ');
    if (!p) break;
    ++p;
  }
  return false;
}

static void v_parse_microdesc_r_line(ConsensusStreamCtx* c, char* line)
{
  /* Format: r <nick> <id-b64-27> <date> <time> <ip> <orport> <dirport> */
  char* tok[8];
  int ntok = 0;
  char* p = line;
  while (*p && ntok < 8) {
    while (*p == ' ') ++p;
    if (!*p) break;
    tok[ntok++] = p;
    while (*p && *p != ' ') ++p;
    if (*p) *p++ = 0;
  }
  if (ntok < 8) return;

  memset(&c->cur, 0, sizeof(c->cur));
  if (d_b64_decode_exact(c->cur.identity, tok[2], strlen(tok[2]), ID_LENGTH) < 0) return;
  c->cur.address = inet_addr(tok[5]);
  c->cur.or_port = (uint16_t)atoi(tok[6]);
  c->cur.dir_port = (uint16_t)atoi(tok[7]);
  c->have_r = 1;
  c->have_m = 0;
}

static int d_process_consensus_line(ConsensusStreamCtx* c, char* line, int len)
{
  if (len > 0 && line[len - 1] == '\r') line[--len] = 0;

  if (!c->header_done) {
    if (strncmp(line, "consensus-method ", 17) == 0) {
      c->cons->method = (unsigned int)atoi(line + 17);
    } else if (strncmp(line, "valid-after ", 12) == 0) {
      c->cons->valid_after = d_parse_date_string(line + 12);
    } else if (strncmp(line, "fresh-until ", 12) == 0) {
      c->cons->fresh_until = d_parse_date_string(line + 12);
    } else if (strncmp(line, "valid-until ", 12) == 0) {
      c->cons->valid_until = d_parse_date_string(line + 12);
    } else if (strncmp(line, "shared-rand-current-value ", 26) == 0) {
      const char* last_sp = strrchr(line, ' ');
      if (last_sp) d_b64_decode_exact(c->cons->shared_rand, last_sp + 1, strlen(last_sp + 1), 32);
    } else if (strncmp(line, "shared-rand-previous-value ", 27) == 0) {
      const char* last_sp = strrchr(line, ' ');
      if (last_sp) d_b64_decode_exact(c->cons->previous_shared_rand, last_sp + 1, strlen(last_sp + 1), 32);
    } else if (strncmp(line, "r ", 2) == 0) {
      c->header_done = 1;
      v_parse_microdesc_r_line(c, line);
    }
    return 0;
  }

  if (c->stopped_relays) return 0;

  if (strncmp(line, "directory-footer", 16) == 0 || strncmp(line, "directory-signature", 19) == 0) {
    if (d_commit_parsed_relay(c) < 0) return -1;
    c->stopped_relays = 1;
    return 0;
  }

  if (line[0] == 'r' && line[1] == ' ') {
    if (d_commit_parsed_relay(c) < 0) return -1;
    v_parse_microdesc_r_line(c, line);
  } else if (c->have_r && line[0] == 'm' && line[1] == ' ') {
    if (d_b64_decode_exact(c->cur.m_digest, line + 2, strlen(line + 2), 32) == 0) {
      c->have_m = 1;
    }
  } else if (c->have_r && line[0] == 's' && line[1] == ' ') {
    if (b_has_flag(line, "HSDir")) c->cur.flags |= MREF_HSDIR;
    if (b_has_flag(line, "Guard")) c->cur.flags |= MREF_GUARD;
    if (b_has_flag(line, "Exit"))  c->cur.flags |= MREF_EXIT;
    if (b_has_flag(line, "Fast") && b_has_flag(line, "Stable") &&
        b_has_flag(line, "Running") && b_has_flag(line, "Valid")) {
      c->cur.flags |= MREF_SUITABLE;
    }
  } else if (c->have_r && line[0] == 'p' && line[1] == 'r' && line[2] == ' ') {
    if (strstr(line + 3, "DirCache=") != NULL) c->cur.flags |= MREF_DIRCACHE;
  }
  return 0;
}

static int d_consensus_on_bytes(void* vctx, const uint8_t* data, size_t len)
{
  ConsensusStreamCtx* c = (ConsensusStreamCtx*)vctx;
  size_t i;

  for (i = 0; i < len; ++i) {
    char ch = (char)data[i];

    /* Special streaming mode for arbitrarily long "params ..." line (> 1,100 bytes) */
    if (c->in_params) {
      if (ch == ' ' || ch == '\n' || ch == '\r') {
        if (c->tok_len > 0) {
          c->tok[c->tok_len] = 0;
          v_handle_param_token(c->cons, c->tok);
          c->tok_len = 0;
        }
        if (ch == '\n') {
          c->in_params = 0;
          c->line_len = 0;
        }
      } else if (c->tok_len < (int)sizeof(c->tok) - 1) {
        c->tok[c->tok_len++] = ch;
      }
      continue;
    }

    if (ch == '\n') {
      c->line[c->line_len] = 0;
      if (d_process_consensus_line(c, c->line, c->line_len) < 0) return -1;
      c->line_len = 0;
    } else {
      if (c->line_len < (int)sizeof(c->line) - 1) {
        c->line[c->line_len++] = ch;
        if (!c->header_done && c->line_len == 7 && memcmp(c->line, "params ", 7) == 0) {
          c->in_params = 1;
          c->tok_len = 0;
        }
      }
    }
  }
  return 0;
}

static int d_parse_http_headers(
  int fd,
  uint8_t* leftover,
  size_t leftover_cap,
  size_t* leftover_len,
  int* is_deflate,
  int* http_status
)
{
  char hdr_line[256];
  int hlen = 0, line_no = 0, total_hdr = 0;
  uint8_t buf[512];
  *is_deflate = -1;
  *http_status = 0;
  *leftover_len = 0;

  while (1) {
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;

    for (ssize_t i = 0; i < n; ++i) {
      if (++total_hdr > 8192) return -1;
      char ch = (char)buf[i];
      if (ch != '\n') {
        if (hlen < (int)sizeof(hdr_line) - 1) hdr_line[hlen++] = ch;
        continue;
      }
      if (hlen > 0 && hdr_line[hlen - 1] == '\r') --hlen;
      hdr_line[hlen] = 0;

      if (line_no++ == 0) {
        if (hlen < 12 || (strncmp(hdr_line, "HTTP/1.0 200", 12) != 0 &&
                          strncmp(hdr_line, "HTTP/1.1 200", 12) != 0)) {
          if (hlen >= 12) *http_status = atoi(hdr_line + 9);
          return -1;
        }
        *http_status = 200;
      } else if (hlen == 0) {
        size_t rem = (size_t)(n - i - 1);
        if (rem > leftover_cap) return -1;
        if (rem > 0) memcpy(leftover, buf + i + 1, rem);
        *leftover_len = rem;
        return 0;
      } else if (strncasecmp(hdr_line, "Content-Encoding:", 17) == 0) {
        const char* v = hdr_line + 17;
        while (*v == ' ' || *v == '\t') ++v;
        if (strncasecmp(v, "deflate", 7) == 0 || strncasecmp(v, "x-deflate", 9) == 0) {
          *is_deflate = 1;
        } else if (strncasecmp(v, "identity", 8) == 0) {
          *is_deflate = 0;
        } else {
          return -1;
        }
      } else if (strncasecmp(hdr_line, "Transfer-Encoding:", 18) == 0) {
        return -1;
      }
      hlen = 0;
    }
  }
}

static int d_download_consensus_microdesc(
  NetworkConsensus* cons,
  MinitorInflater* inf,
  int* out_hsdir_count,
  int* out_saved_refs,
  int* preferred_auth_idx
)
{
  int attempt;
  int start_idx = (int)(MINITOR_RANDOM() % (uint32_t)tor_authorities_count);

  for (attempt = 0; attempt < tor_authorities_count; ++attempt) {
    int auth_idx = (start_idx + attempt) % tor_authorities_count;
    struct sockaddr_in dest;
    char ip_str[20];
    char req[256];
    uint8_t rx[1024];
    size_t leftover_len = 0;
    int fd, is_deflate = -1, status = 0;
    ConsensusStreamCtx ctx;
    uint64_t t0 = MINITOR_GET_TIME();

    if (d_parse_authority(auth_idx, &dest, ip_str, sizeof(ip_str)) < 0) continue;

    MINITOR_LOG(MINITOR_TAG, "Mengunduh consensus Tor dari %s...", ip_str);
    fd = d_open_http_socket(&dest, MINITOR_CONSENSUS_TIMEOUT_SECONDS);
    if (fd < 0) {
      MINITOR_LOG(MINITOR_TAG, "Koneksi consensus gagal (%s, errno=%d)", ip_str, errno);
      continue;
    }

    snprintf(req, sizeof(req),
      "GET /tor/status-vote/current/consensus-microdesc.z HTTP/1.0\r\n"
      "Host: %s\r\n"
      "Accept-Encoding: deflate, identity\r\n"
      "Connection: close\r\n\r\n", ip_str);

    if (d_send_all(fd, req, strlen(req)) < 0 ||
        d_parse_http_headers(fd, rx, sizeof(rx), &leftover_len, &is_deflate, &status) < 0) {
      MINITOR_LOG(MINITOR_TAG, "Header consensus gagal (%s, status=%d)", ip_str, status);
      close(fd);
      continue;
    }

    if (is_deflate < 0) is_deflate = 1; /* .z URL defaults to zlib deflate */

    memset(cons, 0, sizeof(*cons));
    cons->hsdir_interval = HSDIR_INTERVAL_DEFAULT;
    cons->hsdir_n_replicas = HSDIR_N_REPLICAS_DEFAULT;
    cons->hsdir_spread_store = HSDIR_SPREAD_STORE_DEFAULT;

    memset(&ctx, 0, sizeof(ctx));
    ctx.cons = cons;
    ctx.write_buf = (MicroRelayRef*)malloc(sizeof(MicroRelayRef) * MREF_WRITE_BUF_CAP);
    ctx.refs_fd = open(FILESYSTEM_PREFIX "md_refs", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (!ctx.write_buf || ctx.refs_fd < 0) {
      free(ctx.write_buf);
      if (ctx.refs_fd >= 0) close(ctx.refs_fd);
      close(fd);
      return -1;
    }

    if (is_deflate) minitor_inflate_reset(inf);

    int ok = 1;
    if (leftover_len > 0) {
      int rc = is_deflate
        ? minitor_inflate_feed(inf, rx, leftover_len, 1, d_consensus_on_bytes, &ctx)
        : d_consensus_on_bytes(&ctx, rx, leftover_len);
      if (rc < 0) ok = 0;
    }

    while (ok) {
      ssize_t n = recv(fd, rx, sizeof(rx), 0);
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) { ok = 0; break; }
      if (n == 0) {
        if (is_deflate) {
          if (minitor_inflate_feed(inf, rx, 0, 0, d_consensus_on_bytes, &ctx) < 0) ok = 0;
        }
        break;
      }
      int rc = is_deflate
        ? minitor_inflate_feed(inf, rx, (size_t)n, 1, d_consensus_on_bytes, &ctx)
        : d_consensus_on_bytes(&ctx, rx, (size_t)n);
      if (rc < 0) { ok = 0; break; }
    }

    close(fd);
    if (ok) {
      if (d_commit_parsed_relay(&ctx) < 0 || d_flush_refs(&ctx) < 0) ok = 0;
    }
    close(ctx.refs_fd);
    free(ctx.write_buf);

    if (ok && cons->valid_after > 0 && cons->fresh_until > cons->valid_after &&
        cons->valid_until > cons->fresh_until && ctx.hsdir_count > 100 && !ctx.write_err) {
      cons->time_period = d_get_hs_time_period(cons->fresh_until, cons->valid_after, (int)cons->hsdir_interval);
      *out_hsdir_count = ctx.hsdir_count;
      *out_saved_refs = ctx.saved_refs;
      *preferred_auth_idx = auth_idx;
      MINITOR_LOG(MINITOR_TAG,
        "Consensus OK (%s, hsdir=%d, tp=%d, %llums)",
        ip_str, ctx.hsdir_count, cons->time_period,
        (unsigned long long)((MINITOR_GET_TIME() - t0) / 1000));
      return 0;
    }

    MINITOR_LOG(MINITOR_TAG, "Consensus tidak lengkap (%s, hsdir=%d), coba server lain...",
      ip_str, ctx.hsdir_count);
  }

  return -1;
}

/* ============================================================================
 * Phase 1C: Batched /tor/micro/d/<90>.z Streaming Fetch + SHA-256 Matching
 * ============================================================================ */

typedef struct {
  MicroRelayRef refs[MINITOR_MICRODESC_BATCH_SIZE];
  uint8_t matched[MINITOR_MICRODESC_BATCH_SIZE];
  int count;
  int matched_count;
  int sock_fd;
  int attempts;
  int auth_idx;
  uint64_t start_us;
} MicroBatchSlot;

typedef struct {
  MicroBatchSlot* slot;
  const NetworkConsensus* cons;
  StreamingTopKRing* topk;
  FastRelayPool* fast_pool;

  wc_Sha256 sha;
  int active;
  int have_ntor;
  int have_ed;
  uint8_t ntor[32];
  uint8_t ed25519[32];

  char line[256];
  int line_len;
  int line_overflow;

  int hsdirs_matched;
} MicroParseCtx;

static void v_micro_finalize_current(MicroParseCtx* p)
{
  uint8_t digest[32];
  int i;
  if (!p->active) return;
  p->active = 0;

  if (!p->have_ntor || !p->have_ed) {
    wc_InitSha256(&p->sha);
    return;
  }

  if (wc_Sha256Final(&p->sha, digest) != 0) {
    wc_InitSha256(&p->sha);
    return;
  }

  for (i = 0; i < p->slot->count; ++i) {
    if (!p->slot->matched[i] && memcmp(digest, p->slot->refs[i].m_digest, 32) == 0) {
      OnionRelay relay;
      const MicroRelayRef* r = &p->slot->refs[i];
      memset(&relay, 0, sizeof(relay));
      memcpy(relay.identity, r->identity, ID_LENGTH);
      memcpy(relay.digest, r->m_digest, ID_LENGTH);
      memcpy(relay.master_key, p->ed25519, 32);
      memcpy(relay.ntor_onion_key, p->ntor, 32);
      relay.address   = r->address;
      relay.or_port   = r->or_port;
      relay.dir_port  = r->dir_port;
      relay.hsdir     = (r->flags & MREF_HSDIR) != 0;
      relay.suitable  = (r->flags & MREF_SUITABLE) != 0;
      relay.can_guard = (r->flags & MREF_GUARD) != 0;
      relay.can_exit  = (r->flags & MREF_EXIT) != 0;
      relay.dir_cache = (r->flags & MREF_DIRCACHE) != 0;

      if (relay.hsdir) {
        v_get_id_hash(relay.master_key, relay.id_hash_previous,
                      p->cons->time_period, (int)p->cons->hsdir_interval, p->cons->previous_shared_rand);
        v_get_id_hash(relay.master_key, relay.id_hash,
                      p->cons->time_period + 1, (int)p->cons->hsdir_interval, p->cons->shared_rand);
        v_topk_feed_relay(p->topk, &relay);
        if (g_minitor_v3_full_ring_cb) g_minitor_v3_full_ring_cb(&relay);
        p->hsdirs_matched++;
      }
      if (relay.suitable) {
        v_fast_pool_feed(p->fast_pool, &relay);
      }

      p->slot->matched[i] = 1;
      p->slot->matched_count++;
      break;
    }
  }
}

static int d_micro_on_bytes(void* vctx, const uint8_t* data, size_t len)
{
  MicroParseCtx* p = (MicroParseCtx*)vctx;
  size_t i;

  for (i = 0; i < len; ++i) {
    char ch = (char)data[i];
    if (ch != '\n') {
      if (p->line_len == (int)sizeof(p->line) - 1) {
        if (p->active) wc_Sha256Update(&p->sha, (const byte*)p->line, (word32)p->line_len);
        p->line_len = 0;
        p->line_overflow = 1;
      }
      p->line[p->line_len++] = ch;
      continue;
    }

    p->line[p->line_len] = 0;

    if (!p->line_overflow && strcmp(p->line, "onion-key") == 0) {
      /* Boundary of a new microdescriptor: finalize previous, start fresh SHA-256 */
      if (p->active) v_micro_finalize_current(p);
      wc_Sha256Free(&p->sha);
      wc_InitSha256(&p->sha);
      p->active = 1;
      p->have_ntor = 0;
      p->have_ed = 0;
      wc_Sha256Update(&p->sha, (const byte*)"onion-key\n", 10);
    } else if (p->active) {
      if (p->line_len > 0) wc_Sha256Update(&p->sha, (const byte*)p->line, (word32)p->line_len);
      wc_Sha256Update(&p->sha, (const byte*)"\n", 1);

      if (!p->line_overflow) {
        if (strncmp(p->line, "ntor-onion-key ", 15) == 0) {
          if (d_b64_decode_exact(p->ntor, p->line + 15, (size_t)(p->line_len - 15), 32) == 0) {
            p->have_ntor = 1;
          }
        } else if (strncmp(p->line, "id ed25519 ", 11) == 0) {
          if (d_b64_decode_exact(p->ed25519, p->line + 11, (size_t)(p->line_len - 11), 32) == 0) {
            p->have_ed = 1;
          }
        }
      }
    }

    p->line_len = 0;
    p->line_overflow = 0;
  }
  return 0;
}

static int d_start_micro_batch(MicroBatchSlot* slot, char* req_buf, size_t req_cap)
{
  struct sockaddr_in dest;
  char ip_str[20];
  size_t used = 0;
  int i, first = 1, tail;

  if (d_parse_authority(slot->auth_idx, &dest, ip_str, sizeof(ip_str)) < 0) return -1;

  used = (size_t)snprintf(req_buf, req_cap, "GET /tor/micro/d/");
  for (i = 0; i < slot->count; ++i) {
    char b64[48];
    int blen;
    if (slot->matched[i]) continue; /* Only request missing digests on retry! */
    blen = d_b64_encode_nopad(b64, slot->refs[i].m_digest, 32);
    if (used + (size_t)blen + 128 >= req_cap) return -1;
    if (!first) req_buf[used++] = '-';
    first = 0;
    memcpy(req_buf + used, b64, (size_t)blen);
    used += (size_t)blen;
  }
  if (first) return 0; /* All already matched */

  tail = snprintf(req_buf + used, req_cap - used,
    ".z HTTP/1.0\r\nHost: %s\r\nAccept-Encoding: deflate, identity\r\nConnection: close\r\n\r\n",
    ip_str);
  if (tail < 0 || used + (size_t)tail >= req_cap) return -1;
  used += (size_t)tail;

  slot->start_us = MINITOR_GET_TIME();
  slot->sock_fd = d_open_http_socket(&dest, MINITOR_DESCRIPTOR_TIMEOUT_SECONDS);
  if (slot->sock_fd < 0) return -1;

  if (d_send_all(slot->sock_fd, req_buf, used) < 0) {
    close(slot->sock_fd);
    slot->sock_fd = -1;
    return -1;
  }
  return 0;
}

static int d_finish_micro_batch(
  MicroBatchSlot* slot,
  MinitorInflater* inf,
  const NetworkConsensus* cons,
  StreamingTopKRing* topk,
  FastRelayPool* fast_pool,
  int* out_hsdirs_matched
)
{
  uint8_t rx[1024];
  size_t leftover_len = 0;
  int is_deflate = -1, status = 0;
  MicroParseCtx p;
  int ok = 1;

  if (d_parse_http_headers(slot->sock_fd, rx, sizeof(rx), &leftover_len, &is_deflate, &status) < 0) {
    close(slot->sock_fd);
    slot->sock_fd = -1;
    return -1;
  }
  if (is_deflate < 0) is_deflate = 1;

  memset(&p, 0, sizeof(p));
  p.slot = slot;
  p.cons = cons;
  p.topk = topk;
  p.fast_pool = fast_pool;
  wc_InitSha256(&p.sha);

  if (is_deflate) minitor_inflate_reset(inf);

  if (leftover_len > 0) {
    int rc = is_deflate
      ? minitor_inflate_feed(inf, rx, leftover_len, 1, d_micro_on_bytes, &p)
      : d_micro_on_bytes(&p, rx, leftover_len);
    if (rc < 0) ok = 0;
  }

  while (ok) {
    ssize_t n = recv(slot->sock_fd, rx, sizeof(rx), 0);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) { ok = 0; break; }
    if (n == 0) {
      if (is_deflate) {
        if (minitor_inflate_feed(inf, rx, 0, 0, d_micro_on_bytes, &p) < 0) ok = 0;
      }
      break;
    }
    int rc = is_deflate
      ? minitor_inflate_feed(inf, rx, (size_t)n, 1, d_micro_on_bytes, &p)
      : d_micro_on_bytes(&p, rx, (size_t)n);
    if (rc < 0) { ok = 0; break; }
  }

  if (ok && p.active) v_micro_finalize_current(&p);
  wc_Sha256Free(&p.sha);

  close(slot->sock_fd);
  slot->sock_fd = -1;

  *out_hsdirs_matched += p.hsdirs_matched;
  return (ok && slot->matched_count == slot->count) ? 0 : -1;
}

static int d_fetch_all_microdescriptors(
  const NetworkConsensus* cons,
  MinitorInflater* inf,
  StreamingTopKRing* topk,
  FastRelayPool* fast_pool,
  int total_staged,
  int start_auth_idx,
  int* out_hsdirs_matched
)
{
  const int N = MINITOR_MICRODESC_CONCURRENCY;
  MicroBatchSlot* slots = (MicroBatchSlot*)calloc((size_t)N, sizeof(MicroBatchSlot));
  size_t req_cap = (size_t)MINITOR_MICRODESC_BATCH_SIZE * 45 + 256;
  char* req_buf = (char*)malloc(req_cap);
  int refs_fd = open(FILESYSTEM_PREFIX "md_refs", O_RDONLY);
  int eof_refs = 0, next_auth = start_auth_idx;
  int batches_done = 0, total_batches = (total_staged + MINITOR_MICRODESC_BATCH_SIZE - 1) / MINITOR_MICRODESC_BATCH_SIZE;
  int i;

  *out_hsdirs_matched = 0;
  if (!slots || !req_buf || refs_fd < 0) {
    free(slots);
    free(req_buf);
    if (refs_fd >= 0) close(refs_fd);
    return -1;
  }

  for (i = 0; i < N; ++i) slots[i].sock_fd = -1;

  for (;;) {
    /* 1. Fill idle slots from /spiffs/md_refs and start HTTP requests */
    int active_slots = 0;
    for (i = 0; i < N; ++i) {
      if (slots[i].count == 0 && !eof_refs) {
        ssize_t got = read(refs_fd, slots[i].refs, sizeof(MicroRelayRef) * MINITOR_MICRODESC_BATCH_SIZE);
        if (got <= 0) {
          eof_refs = 1;
        } else {
          slots[i].count = (int)((size_t)got / sizeof(MicroRelayRef));
          slots[i].matched_count = 0;
          memset(slots[i].matched, 0, sizeof(slots[i].matched));
          slots[i].attempts = 0;
          slots[i].auth_idx = (next_auth++) % tor_authorities_count;
        }
      }

      if (slots[i].count > 0 && slots[i].sock_fd < 0) {
        while (slots[i].attempts < MINITOR_BATCH_MAX_ATTEMPTS) {
          slots[i].attempts++;
          if (d_start_micro_batch(&slots[i], req_buf, req_cap) == 0) break;
          slots[i].auth_idx = (slots[i].auth_idx + 1) % tor_authorities_count;
        }
        if (slots[i].sock_fd < 0) {
          /* Batch exhausted retries: drop remaining missing relays and move on */
          batches_done++;
          slots[i].count = 0;
        }
      }

      if (slots[i].sock_fd >= 0) active_slots++;
    }

    if (active_slots == 0 && eof_refs) break;
    if (active_slots == 0) continue;

    /* 2. Poll active sockets */
    struct pollfd pfds[MINITOR_MICRODESC_CONCURRENCY];
    for (i = 0; i < N; ++i) {
      pfds[i].fd = slots[i].sock_fd;
      pfds[i].events = POLLIN;
      pfds[i].revents = 0;
    }

    int pr = poll(pfds, N, 1000);
    if (pr < 0 && errno == EINTR) continue;

    for (i = 0; i < N; ++i) {
      if (slots[i].sock_fd < 0) continue;
      uint64_t age_us = MINITOR_GET_TIME() - slots[i].start_us;
      int timed_out = age_us >= (uint64_t)MINITOR_DESCRIPTOR_TIMEOUT_SECONDS * 1000000ULL;

      if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) && !timed_out) {
        continue;
      }

      int rc = -1;
      if (!timed_out && (pfds[i].revents & (POLLIN | POLLHUP))) {
        rc = d_finish_micro_batch(&slots[i], inf, cons, topk, fast_pool, out_hsdirs_matched);
      } else {
        close(slots[i].sock_fd);
        slots[i].sock_fd = -1;
      }

      if (rc == 0 || slots[i].attempts >= MINITOR_BATCH_MAX_ATTEMPTS) {
        batches_done++;
        if (batches_done % 18 == 0 || batches_done == total_batches) {
          int pct = (total_batches > 0) ? (batches_done * 100 / total_batches) : 100;
          MINITOR_LOG(MINITOR_TAG, "Sync microdesc %d%% (%d/%d)",
            pct, batches_done, total_batches);
        }
        slots[i].count = 0;
      } else {
        /* Rotate to next authority to fetch only the remaining unmatched digests */
        slots[i].auth_idx = (slots[i].auth_idx + 1) % tor_authorities_count;
      }
    }
  }

  for (i = 0; i < N; ++i) {
    if (slots[i].sock_fd >= 0) close(slots[i].sock_fd);
  }
  close(refs_fd);
  free(req_buf);
  free(slots);
  return 0;
}

/* ============================================================================
 * Phase 1D: Commit Compact Consensus + Top-K HSDirs + Fast Pool to SPIFFS
 * ============================================================================ */

static int d_write_compact_consensus_header(const NetworkConsensus* cons)
{
  char buf[512];
  char va[24], fu[24], vu[24];
  char sr_prev[48], sr_cur[48];
  struct tm t;
  int fd, len;

  gmtime_r(&cons->valid_after, &t);
  snprintf(va, sizeof(va), "%04d-%02d-%02d %02d:%02d:%02d",
    t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec);
  gmtime_r(&cons->fresh_until, &t);
  snprintf(fu, sizeof(fu), "%04d-%02d-%02d %02d:%02d:%02d",
    t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec);
  gmtime_r(&cons->valid_until, &t);
  snprintf(vu, sizeof(vu), "%04d-%02d-%02d %02d:%02d:%02d",
    t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec);

  d_b64_encode_nopad(sr_prev, cons->previous_shared_rand, 32);
  d_b64_encode_nopad(sr_cur, cons->shared_rand, 32);

  len = snprintf(buf, sizeof(buf),
    "consensus-method %u\n"
    "valid-after %s\n"
    "fresh-until %s\n"
    "valid-until %s\n"
    "shared-rand-previous-value 9 %s=\n"
    "shared-rand-current-value 9 %s=\n"
    "params hsdir_interval=%u hsdir_n_replicas=%u hsdir_spread_store=%u\n"
    "dir-source v3\n",
    cons->method, va, fu, vu, sr_prev, sr_cur,
    cons->hsdir_interval, cons->hsdir_n_replicas, cons->hsdir_spread_store);

  if (len <= 0 || len >= (int)sizeof(buf)) return -1;
  fd = open(FILESYSTEM_PREFIX "consensus", O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (fd < 0) return -1;
  if (write(fd, buf, (size_t)len) != len) {
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

static int d_try_load_cached_consensus(void)
{
  int fd = open(FILESYSTEM_PREFIX "consensus", O_RDONLY);
  char buf[512];
  ssize_t n;
  NetworkConsensus cached;
  time_t now = 0;

  if (fd < 0) return -1;
  n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = 0;

  memset(&cached, 0, sizeof(cached));
  cached.hsdir_interval = HSDIR_INTERVAL_DEFAULT;
  cached.hsdir_n_replicas = HSDIR_N_REPLICAS_DEFAULT;
  cached.hsdir_spread_store = HSDIR_SPREAD_STORE_DEFAULT;

  char* p = buf;
  while (*p) {
    char* nl = strchr(p, '\n');
    if (nl) *nl = 0;
    if (strncmp(p, "consensus-method ", 17) == 0) {
      cached.method = (unsigned int)atoi(p + 17);
    } else if (strncmp(p, "valid-after ", 12) == 0) {
      cached.valid_after = d_parse_date_string(p + 12);
    } else if (strncmp(p, "fresh-until ", 12) == 0) {
      cached.fresh_until = d_parse_date_string(p + 12);
    } else if (strncmp(p, "valid-until ", 12) == 0) {
      cached.valid_until = d_parse_date_string(p + 12);
    } else if (strncmp(p, "shared-rand-current-value ", 26) == 0) {
      const char* sp = strrchr(p, ' ');
      if (sp) d_b64_decode_exact(cached.shared_rand, sp + 1, strlen(sp + 1), 32);
    } else if (strncmp(p, "shared-rand-previous-value ", 27) == 0) {
      const char* sp = strrchr(p, ' ');
      if (sp) d_b64_decode_exact(cached.previous_shared_rand, sp + 1, strlen(sp + 1), 32);
    } else if (strncmp(p, "params ", 7) == 0) {
      char* q = p + 7;
      while (*q) {
        char* sp = strchr(q, ' ');
        if (sp) *sp = 0;
        v_handle_param_token(&cached, q);
        if (!sp) break;
        q = sp + 1;
      }
    }
    if (!nl) break;
    p = nl + 1;
  }

  time(&now);
  if (cached.valid_until <= now || cached.valid_after <= 0 || cached.fresh_until <= cached.valid_after) {
    return -1;
  }

  if (cached.valid_until != d_get_hsdir_relay_valid_until() ||
      d_load_hsdir_relay_count() <= 0 ||
      cached.valid_until != d_get_fast_relay_valid_until() ||
      d_load_fast_relay_count() <= 0) {
    return -1;
  }

  d_load_cache_relay_count();
  cached.time_period = d_get_hs_time_period(cached.fresh_until, cached.valid_after, (int)cached.hsdir_interval);

  MINITOR_MUTEX_TAKE_BLOCKING(network_consensus_mutex);
  network_consensus = cached;
  MINITOR_MUTEX_GIVE(network_consensus_mutex);

  MINITOR_LOG(MINITOR_TAG, "Cache consensus valid (hsdir=%d, fast=%d)",
    d_get_hsdir_relay_count(), d_get_fast_relay_count());
  return 0;
}

static int d_commit_topk_and_fast(
  const NetworkConsensus* cons,
  const StreamingTopKRing* topk,
  const FastRelayPool* fast_pool
)
{
  OnionRelay* unique_hsdir = (OnionRelay*)malloc(sizeof(OnionRelay) * (MINITOR_TOP_K_PER_INDEX * 6));
  int ucount = 0, p, rep, i, k;

  if (!unique_hsdir) return -1;

  /* Collect union of all 6 Top-K buckets (deduplicated by identity) */
  for (p = 0; p < 2; ++p) {
    for (i = 0; i < topk->least[p].count; ++i) {
      const OnionRelay* r = &topk->least[p].entries[i];
      int dup = 0;
      for (k = 0; k < ucount; ++k) {
        if (memcmp(unique_hsdir[k].identity, r->identity, ID_LENGTH) == 0) { dup = 1; break; }
      }
      if (!dup) unique_hsdir[ucount++] = *r;
    }
    for (rep = 0; rep < 2; ++rep) {
      for (i = 0; i < topk->greater[p][rep].count; ++i) {
        const OnionRelay* r = &topk->greater[p][rep].entries[i];
        int dup = 0;
        for (k = 0; k < ucount; ++k) {
          if (memcmp(unique_hsdir[k].identity, r->identity, ID_LENGTH) == 0) { dup = 1; break; }
        }
        if (!dup) unique_hsdir[ucount++] = *r;
      }
    }
  }

  if (ucount == 0 || fast_pool->guard_count < 1 || (fast_pool->guard_count + fast_pool->middle_count) < 3) {
    free(unique_hsdir);
    return -1;
  }

  if (d_reset_staging_hsdir_relays() < 0 ||
      d_reset_staging_cache_relays() < 0 ||
      d_reset_staging_fast_relays() < 0) {
    free(unique_hsdir);
    return -1;
  }

  for (i = 0; i < ucount; ++i) {
    if (d_create_hsdir_relay(&unique_hsdir[i]) < 0) {
      free(unique_hsdir);
      return -1;
    }
  }
  free(unique_hsdir);

  for (i = 0; i < fast_pool->guard_count; ++i) {
    if (d_create_fast_relay((OnionRelay*)&fast_pool->guards[i]) < 0) return -1;
  }
  for (i = 0; i < fast_pool->middle_count; ++i) {
    if (d_create_fast_relay((OnionRelay*)&fast_pool->middles[i]) < 0) return -1;
  }

  if (d_set_staging_hsdir_relay_valid_until(cons->valid_until) < 0 ||
      d_set_staging_cache_relay_valid_until(cons->valid_until) < 0 ||
      d_set_staging_fast_relay_valid_until(cons->valid_until) < 0) {
    return -1;
  }

  if (d_write_compact_consensus_header(cons) < 0) return -1;

  MINITOR_MUTEX_TAKE_BLOCKING(network_consensus_mutex);
  network_consensus = *cons;
  int fin = d_finalize_staged_relay_lists();
  MINITOR_MUTEX_GIVE(network_consensus_mutex);

  if (fin < 0) return -1;

  return 0;
}

static int d_download_consensus(void)
{
  MinitorInflater inf;
  NetworkConsensus cons;
  StreamingTopKRing* topk = NULL;
  FastRelayPool* fast_pool = NULL;
  int hsdir_seen = 0, staged_refs = 0, pref_auth = 0, hsdir_matched = 0;
  uint64_t t_start = MINITOR_GET_TIME();
  int ret = -1;

  if (d_try_load_cached_consensus() == 0) {
    return 0;
  }

  if (minitor_inflate_alloc(&inf) < 0) {
    MINITOR_LOG(MINITOR_TAG, "OOM inflate window");
    return -1;
  }

  if (d_download_consensus_microdesc(&cons, &inf, &hsdir_seen, &staged_refs, &pref_auth) < 0) {
    goto cleanup;
  }

  topk = (StreamingTopKRing*)calloc(1, sizeof(StreamingTopKRing));
  fast_pool = (FastRelayPool*)calloc(1, sizeof(FastRelayPool));
  if (!topk || !fast_pool) {
    MINITOR_LOG(MINITOR_TAG, "OOM Top-K / Fast pools");
    goto cleanup;
  }

  if (d_init_top_k_ring(topk, &cons) < 0) {
    MINITOR_LOG(MINITOR_TAG, "Gagal derivasi hs_index dari %s", MINITOR_SERVICE_KEY_DIR);
    goto cleanup;
  }

  if (d_fetch_all_microdescriptors(&cons, &inf, topk, fast_pool, staged_refs, pref_auth, &hsdir_matched) < 0) {
    goto cleanup;
  }

  /* Free 32KB inflate window BEFORE committing to SPIFFS */
  minitor_inflate_free(&inf);
  unlink(FILESYSTEM_PREFIX "md_refs");

  int cov_pct = (hsdir_seen > 0) ? (int)((int64_t)hsdir_matched * 100 / hsdir_seen) : 0;
  MINITOR_LOG(MINITOR_TAG, "Microdesc selesai: %d/%d (%d%%) dalam %llus",
    hsdir_matched, hsdir_seen, cov_pct,
    (unsigned long long)((MINITOR_GET_TIME() - t_start) / 1000000ULL));

  if (cov_pct < MINITOR_MIN_COVERAGE_PERCENT) {
    MINITOR_LOG(MINITOR_TAG, "Coverage %d%% < %d%%; dibatalkan",
      cov_pct, MINITOR_MIN_COVERAGE_PERCENT);
    goto cleanup;
  }

  if (d_commit_topk_and_fast(&cons, topk, fast_pool) < 0) {
    MINITOR_LOG(MINITOR_TAG, "Gagal menyimpan Top-K & Fast list");
    goto cleanup;
  }

  ret = 0;

cleanup:
  minitor_inflate_free(&inf);
  unlink(FILESYSTEM_PREFIX "md_refs");
  free(topk);
  free(fast_pool);
  return ret;
}

int d_fetch_consensus_info(void)
{
  time_t now = 0;
  if (d_download_consensus() < 0) {
    return -1;
  }

  time(&now);
  if (consensus_timer != NULL && network_consensus.valid_until > now) {
    long wait_sec = (long)(network_consensus.valid_until - now);
    if (wait_sec < 60) wait_sec = 60;
    MINITOR_TIMER_SET_MS_BLOCKING(consensus_timer, 1000 * wait_sec);
  }

  return 0;
}
