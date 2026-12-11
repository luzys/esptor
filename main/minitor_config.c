#include "../include/config.h"

/* Verified active Tor Directory Authorities from live Nov 2026 consensus-method 38.
 * Ordered with fastest HTTP DirPort responders first; consensus_v3 rotates across all. */
int tor_authorities_count = 9;

const char* tor_authorities[] =
{
  "45.66.35.11 dirport=80",       /* dizum */
  "199.58.81.140 dirport=80",     /* longclaw */
  "217.196.147.77 dirport=80",    /* tor26 */
  "204.13.164.118 dirport=80",    /* sekhmet */
  "193.23.244.244 dirport=80",    /* dannenberg */
  "131.188.40.189 dirport=80",    /* gabelmoo */
  "216.218.219.41 dirport=80",    /* faravahar */
  "91.223.231.13 dirport=443",    /* maatuska (DirPort 443) */
  "128.31.0.39 dirport=9231"      /* moria1 (DirPort 9231) */
};
