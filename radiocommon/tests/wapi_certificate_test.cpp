// SPDX-License-Identifier: GPL-2.0-only
#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <cstring>
#include <windows.h>
#include <bcrypt.h>
#include "sta_wapi_cng.h"
#include "crypto.h"

namespace {
using namespace sta_wapi;
struct TestSigner {
  BCRYPT_ALG_HANDLE alg = nullptr;
  BCRYPT_KEY_HANDLE key = nullptr;
  Point pub{};
  TestSigner() {
    wchar_t curve[] = BCRYPT_ECC_CURVE_EC192WAPI;
    assert(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_ALGORITHM, nullptr, 0) >= 0);
    assert(BCryptSetProperty(alg, BCRYPT_ECC_CURVE_NAME, reinterpret_cast<PUCHAR>(curve), sizeof(curve), 0) >= 0);
    assert(BCryptGenerateKeyPair(alg, &key, 0, 0) >= 0);
    assert(BCryptFinalizeKeyPair(key, 0) >= 0);
    uint8_t blob[56];
    ULONG n = 0;
    assert(BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof(blob), &n, 0) >= 0 && n == 56);
    pub[0] = 4;
    std::memcpy(pub.data()+1, blob+8, 48);
  }
  Signature sign(const uint8_t *data, size_t len) {
    uint8_t hash[32];
    assert(crypto::sha256(data, len, hash));
    Signature sig{};
    ULONG n = 0;
    assert(BCryptSignHash(key, nullptr, hash, sizeof(hash), sig.data(), 48, &n, 0) >= 0 && n == 48);
    return sig;
  }
  ~TestSigner() { BCryptDestroyKey(key); BCryptCloseAlgorithmProvider(alg,0); }
};
} // namespace

void test_wapi_certificate() {
  Agreement a, b;
  Point ap{}, sta{};
  assert(a.start(ap) && b.start(sta) && ap != sta);
  uint8_t n1[32]{1}, n2[32]{2}, first[16]{}, second[16]{};
  assert(a.derive(sta, n1, n2, first) && b.derive(ap, n1, n2, second));
  assert(!std::memcmp(first, second, 16));
  assert(b.derive(ap, n2, n1, second) && std::memcmp(first, second, 16));
  a.clear();
  assert(!a.derive(sta, n1, n2, first));
  TestSigner asu;
  auto sig = asu.sign(n1, sizeof(n1));
  assert(verify(asu.pub, n1, sizeof(n1), sig));
  assert(!verify(asu.pub, n2, sizeof(n2), sig));
  std::puts("PASS: Windows CNG ec192wapi provider, ECDH agreement, ECDSA signature and nonce binding");
}
