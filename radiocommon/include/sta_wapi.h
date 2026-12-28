// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

struct StationNegotiationTest;

namespace sta_wapi {
using Bytes = std::vector<uint8_t>;
bool offers_psk(const uint8_t *ie, size_t len);
Bytes association();

// One WAI security association per BSSID. Keep a pending unicast negotiation
// separate from the installed keys until the peer authenticates the transcript.
class Session {
 public:
  Session() = default;
  ~Session() { clear(); }
  Session(const Session &) = delete;
  Session &operator=(const Session &) = delete;
  void clear();
  bool begin(const uint8_t ap[6], const uint8_t sta[6], const Bytes &ie,
             const uint8_t *password, size_t len);
  bool receive(const uint8_t *packet, size_t len, Bytes &reply);
  bool ready() const { return pair_ && group_; }
  bool seal(Bytes &frame, size_t h);
  bool open(const uint8_t *frame, size_t len, size_t h, Bytes &body);

 private:
  friend struct ::StationNegotiationTest;
  bool request(const uint8_t *body, const uint8_t nonce[32], Bytes &reply);
  bool confirm(const uint8_t *body, size_t len);
  bool announce(const uint8_t *body, Bytes &reply);
  bool respond(uint8_t subtype, const Bytes &body, Bytes &reply);
  using Pn = std::array<uint8_t, 16>;
  struct Keys {
    uint8_t bk[16], bkid[16], pending[96], active[64], next_challenge[32], multicast[32];
  } keys_{};
  uint8_t addr_[12]{}, usk_ = 0, msk_ = 0;
  bool started_ = false, pair_ = false, group_ = false;
  Bytes ap_ie_, request_, response_, announcement_, ack_;
  Pn tx_{}, notification_{};
  std::array<Pn, 16> rx_{}, rx_group_{};
  uint16_t seq_ = 0;
};
} // namespace sta_wapi
