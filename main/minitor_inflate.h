/* Portable streaming zlib/deflate decompressor for Minitor v3.
 * Uses ESP32 mask ROM miniz (tinfl_decompress) on ESP-IDF (0 bytes Flash)
 * and standard zlib on POSIX host tests.
 */
#ifndef MINITOR_INFLATE_H
#define MINITOR_INFLATE_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef int (*minitor_inflate_cb_t)(void* ctx, const uint8_t* data, size_t len);

#ifdef ESP_PLATFORM

#if __has_include("esp32/rom/miniz.h")
  #include "esp32/rom/miniz.h"
#elif __has_include("rom/miniz.h")
  #include "rom/miniz.h"
#else
  #error "ESP32 ROM miniz.h not found"
#endif

typedef struct {
  tinfl_decompressor* decomp;
  uint8_t* dict;          /* 32768-byte LZ77 sliding window */
  size_t dict_ofs;
  int done;
  int err;
} MinitorInflater;

static inline int minitor_inflate_alloc(MinitorInflater* inf)
{
  memset(inf, 0, sizeof(*inf));
  inf->decomp = (tinfl_decompressor*)malloc(sizeof(tinfl_decompressor));
  inf->dict = (uint8_t*)malloc(TINFL_LZ_DICT_SIZE);
  if (!inf->decomp || !inf->dict) {
    free(inf->decomp);
    free(inf->dict);
    inf->decomp = NULL;
    inf->dict = NULL;
    return -1;
  }
  return 0;
}

static inline void minitor_inflate_reset(MinitorInflater* inf)
{
  tinfl_init(inf->decomp);
  inf->dict_ofs = 0;
  inf->done = 0;
  inf->err = 0;
}

static inline void minitor_inflate_free(MinitorInflater* inf)
{
  free(inf->decomp);
  free(inf->dict);
  inf->decomp = NULL;
  inf->dict = NULL;
}

static inline int minitor_inflate_feed(
  MinitorInflater* inf,
  const uint8_t* in,
  size_t in_len,
  int has_more_input,
  minitor_inflate_cb_t cb,
  void* ctx
)
{
  size_t in_pos = 0;
  if (inf->err) return -1;
  if (inf->done) return 0;

  while (in_pos < in_len || (!has_more_input && !inf->done)) {
    size_t in_bytes = in_len - in_pos;
    size_t out_bytes = TINFL_LZ_DICT_SIZE - inf->dict_ofs;
    mz_uint32 flags = TINFL_FLAG_PARSE_ZLIB_HEADER;
    if (has_more_input) flags |= TINFL_FLAG_HAS_MORE_INPUT;

    tinfl_status st = tinfl_decompress(
      inf->decomp,
      in + in_pos,
      &in_bytes,
      inf->dict,
      inf->dict + inf->dict_ofs,
      &out_bytes,
      flags
    );

    in_pos += in_bytes;

    if (out_bytes > 0) {
      if (cb(ctx, inf->dict + inf->dict_ofs, out_bytes) < 0) {
        inf->err = 1;
        return -1;
      }
      inf->dict_ofs = (inf->dict_ofs + out_bytes) & (TINFL_LZ_DICT_SIZE - 1);
    }

    if (st == TINFL_STATUS_DONE) {
      inf->done = 1;
      return 0;
    }
    if (st < 0) {
      inf->err = 1;
      return -1;
    }
    if (st == TINFL_STATUS_NEEDS_MORE_INPUT) {
      if (!has_more_input && in_bytes == 0 && out_bytes == 0) {
        inf->err = 1;
        return -1;
      }
      break;
    }
    /* TINFL_STATUS_HAS_MORE_OUTPUT: continue loop with remaining output */
  }
  return 0;
}

#else /* POSIX / Linux host using system zlib */

#include <zlib.h>

typedef struct {
  z_stream strm;
  int initialized;
  uint8_t* outbuf;
  int done;
  int err;
} MinitorInflater;

static inline int minitor_inflate_alloc(MinitorInflater* inf)
{
  memset(inf, 0, sizeof(*inf));
  inf->outbuf = (uint8_t*)malloc(4096);
  if (!inf->outbuf) return -1;
  return 0;
}

static inline void minitor_inflate_reset(MinitorInflater* inf)
{
  if (inf->initialized) {
    inflateEnd(&inf->strm);
    inf->initialized = 0;
  }
  memset(&inf->strm, 0, sizeof(inf->strm));
  /* windowBits = 15 + 32 accepts zlib OR gzip header; 15 accepts zlib */
  if (inflateInit2(&inf->strm, 15 + 32) == Z_OK) {
    inf->initialized = 1;
    inf->done = 0;
    inf->err = 0;
  } else {
    inf->err = 1;
  }
}

static inline void minitor_inflate_free(MinitorInflater* inf)
{
  if (inf->initialized) {
    inflateEnd(&inf->strm);
    inf->initialized = 0;
  }
  free(inf->outbuf);
  inf->outbuf = NULL;
}

static inline int minitor_inflate_feed(
  MinitorInflater* inf,
  const uint8_t* in,
  size_t in_len,
  int has_more_input,
  minitor_inflate_cb_t cb,
  void* ctx
)
{
  if (inf->err || !inf->initialized) return -1;
  if (inf->done) return 0;

  inf->strm.next_in = (Bytef*)in;
  inf->strm.avail_in = (uInt)in_len;

  while (inf->strm.avail_in > 0 || (!has_more_input && !inf->done)) {
    inf->strm.next_out = inf->outbuf;
    inf->strm.avail_out = 4096;

    int rc = inflate(&inf->strm, has_more_input ? Z_NO_FLUSH : Z_FINISH);
    size_t produced = 4096 - inf->strm.avail_out;

    if (produced > 0) {
      if (cb(ctx, inf->outbuf, produced) < 0) {
        inf->err = 1;
        return -1;
      }
    }

    if (rc == Z_STREAM_END) {
      inf->done = 1;
      return 0;
    }
    if (rc != Z_OK && rc != Z_BUF_ERROR) {
      inf->err = 1;
      return -1;
    }
    if (rc == Z_BUF_ERROR && produced == 0) {
      if (!has_more_input) {
        inf->err = 1;
        return -1;
      }
      break;
    }
  }
  return 0;
}

#endif /* ESP_PLATFORM */

#endif /* MINITOR_INFLATE_H */
