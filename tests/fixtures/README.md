# Descriptor fixtures (public directory data)

Retrieved 2026-11-12 from the HTTP endpoints below. Bodies were decoded by urllib.
The local HTTP proxy added chunked transfer framing; tests reconstruct an uncompressed HTTP/1.0 response with Content-Encoding: identity. These are parser fixtures, not a trusted/usable consensus cache.

- http://131.188.40.189/tor/server/authority — SHA256 `6e7c63c5335da3b9abb945fdae9c47c280dae3ccaa6cc744a60a94e43aef829f`
- http://216.218.219.41/tor/server/authority — SHA256 `bb2634c2dc666fb6001376ec19e9b42ef57e29c84d8cd29544518343eb1f7dfb`
- http://45.66.35.11/tor/server/authority — SHA256 `8672259977b6575c7f40073ca15c13c1ad485e5ced5f338b26d0f980703e52c9`
