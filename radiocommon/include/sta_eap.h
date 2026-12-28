// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sta_eap {
// EAPHost receives only a Windows EapHostConfig, never a user password or private key.
class Peer {
public:
  Peer() = default;
  Peer(const Peer &) = delete;
  Peer &operator=(const Peer &) = delete;
  ~Peer() { close(); }
  bool begin(const std::string &config);
  void close();
  enum class Action { Ignore, Reply, Accepted, Failed };
  Action process(const uint8_t *eapol, size_t len, std::vector<uint8_t> &reply, uint8_t pmk[32]);
private:
  unsigned long _session = 0;
  bool _initialized = false, _active = false;
};

// Verify that the installed EAP method can consume the profile without starting a session.
unsigned profile_method(const std::string &config);
bool client_key(const uint8_t *attr, size_t len, uint8_t pmk[32]);
bool valid_request(const uint8_t *packet, size_t len);
} // namespace sta_eap
