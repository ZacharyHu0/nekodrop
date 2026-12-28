#include "sta_eap.h"
#include <fstream>
#include <iterator>
#include <iostream>
#include <algorithm>

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  std::ifstream in(argv[1], std::ios::binary);
  std::vector<uint8_t> bytes{std::istreambuf_iterator<char>{in}, {}};
  if (bytes.empty()) return 3;
  sta_eap::SuitePolicy policy;
  size_t pos = 0;
  uint8_t id = 0;
  bool ok = true;
  while (ok && pos < bytes.size()) {
    const auto count = std::min<size_t>(73, bytes.size() - pos);
    const bool more = pos + count < bytes.size();
    uint8_t flags = uint8_t((pos == 0 ? 128 : 0) | (more ? 64 : 0));
    const size_t n = 6 + count + (pos ? 0 : 4);
    std::vector<uint8_t> frame{2,0,0,uint8_t(n),1,++id,0,uint8_t(n),13,flags};
    if (!pos) {
      for (int i = 24; i >= 0; i -= 8) frame.push_back(uint8_t(bytes.size() >> i));
    }
    frame.insert(frame.end(),bytes.begin()+pos,bytes.begin()+pos+count);
    ok = policy.observe(frame.data(),frame.size());
    pos += count;
  }
  const bool accepted = ok && policy.ready();
  std::cout << "Server flight: " << bytes.size() << " bytes, accepted=" << accepted << std::endl;
  return accepted == (std::string(argv[2]) == "accept") ? 0 : 1;
}
