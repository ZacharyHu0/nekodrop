// SPDX-License-Identifier: GPL-2.0-only
/* Host CCMP-128 and GCMP-128/256 using Windows CNG AES-CCM/GCM:
 * the MT7902 radio runs the card's sniffer and sends frames as given, so the
 * Wi-Fi station's frames are sealed and opened here instead of in the
 * firmware's key table. */
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>
#include "sta_rsn.h"

namespace ccmp {

constexpr size_t kHeaderLen = 8, kMicLen = 8;

/* The 802.11 header length of a frame (3 or 4 addresses, QoS control, HTC). */
size_t header_len(const uint8_t *f, size_t len);

/* The 48-bit packet number in a CCMP header. */
uint64_t packet_number(const uint8_t hdr[8]);

class Key {
public:
  Key() = default;
  ~Key();
  Key(const Key &) = delete;
  Key &operator=(const Key &) = delete;

  bool set(const uint8_t *tk, sta_rsn::Pairwise suite = sta_rsn::Pairwise::Ccmp128);
  void clear();
  bool valid() const { return _key != nullptr; }
  // Authenticate a BIP-GMAC-256 body (all AAD, zero ciphertext).
  bool verify_gmac(const uint8_t nonce[12], const uint8_t *aad, size_t n, const uint8_t tag[16]) const;

  /* `plain`: a frame without the protected bit. Out: the same header with
   * the protected bit, the CCMP header (PN, key ID), the sealed body and the
   * MIC. */
  bool seal(const uint8_t *plain, size_t len, uint64_t pn, unsigned key_id, std::vector<uint8_t> &out) const;
  /* `frame`: a protected frame with its CCMP header and MIC. Out: header and
   * CCMP header as received, then the plaintext body (no MIC). */
  bool open(const uint8_t *frame, size_t len, std::vector<uint8_t> &out) const;

private:
  sta_rsn::Pairwise _suite = sta_rsn::Pairwise::Other;
  void *_alg = nullptr, *_key = nullptr;
};

} // namespace ccmp
