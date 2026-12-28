// SPDX-License-Identifier: GPL-2.0-only
#include "sta_eap.h"

#include <windows.h>
#include <objbase.h>
#include <eaphostpeerconfigapis.h>
#include <EapHostPeerTypes.h>
#include <eappapis.h>
#include <memory>
#include <cstring>

namespace sta_eap {
namespace {
struct Release {
  void operator()(IUnknown *p) const { p->Release(); }
};
struct Com {
  HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  ~Com() { if (SUCCEEDED(hr)) CoUninitialize(); }
};
constexpr DWORD kFlags = EAP_FLAG_MACHINE_AUTH | EAP_FLAG_NON_INTERACTIVE |
                         EAP_FLAG_SERVER_VALIDATION_REQUIRED | EAP_FLAG_CONFG_READONLY;
struct Blob {
  DWORD size = 0;
  BYTE *bytes = nullptr;
  ~Blob() { if (bytes) EapHostPeerFreeMemory(bytes); }
};
bool config_blob(const std::string &xml, DWORD flags, EAP_METHOD_TYPE &type, Blob &blob) {
  if (xml.empty() || xml.size() > 65536 || xml.find('<') == std::string::npos ||
      xml.find("<!") != std::string::npos || xml.find(char(0)) != std::string::npos) return false;
  Com com;
  if (FAILED(com.hr) && com.hr != RPC_E_CHANGED_MODE) return false;
  IXMLDOMDocument2 *raw_doc = nullptr;
  if (FAILED(CoCreateInstance(__uuidof(DOMDocument60), nullptr, CLSCTX_INPROC_SERVER,
                              IID_PPV_ARGS(&raw_doc)))) return false;
  std::unique_ptr<IXMLDOMDocument2, Release> doc(raw_doc);
  if (FAILED(doc->put_async(VARIANT_FALSE)) || FAILED(doc->put_resolveExternals(VARIANT_FALSE)) ||
      FAILED(doc->put_validateOnParse(VARIANT_FALSE))) return false;
  const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, xml.data(), static_cast<int>(xml.size()), nullptr, 0);
  if (!n) return false;
  BSTR input = SysAllocStringLen(nullptr, n);
  if (!input) return false;
  VARIANT_BOOL ok = VARIANT_FALSE;
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, xml.data(), static_cast<int>(xml.size()), input, n) == n)
    doc->loadXML(input, &ok);
  SysFreeString(input);
  IXMLDOMElement *raw_root = nullptr;
  if (!ok || FAILED(doc->get_documentElement(&raw_root)) || !raw_root) return false;
  std::unique_ptr<IXMLDOMElement, Release> root(raw_root);
  EAP_ERROR *error = nullptr;
  const DWORD status = EapHostPeerConfigXml2Blob(flags, root.get(), &blob.size, &blob.bytes, &type, &error);
  if (error) EapHostPeerFreeErrorMemory(error);
  return !status && blob.bytes && blob.size && type.eapType.dwVendorId == 0 &&
         (type.eapType.type == 13 || type.eapType.type == 25 || type.eapType.type == 21);
}
struct PeerError {
  EAP_ERROR *ptr = nullptr;
  ~PeerError() { if (ptr) EapHostPeerFreeEapError(ptr); }
};
} // namespace

unsigned profile_method(const std::string &config) {
  EAP_METHOD_TYPE type{};
  Blob blob;
  return config_blob(config, kFlags, type, blob) ? type.eapType.type : 0;
}

bool Peer::begin(const std::string &config) {
  close();
  EAP_METHOD_TYPE type{};
  Blob blob;
  if (!config_blob(config, kFlags, type, blob) || EapHostPeerInitialize()) return false;
  _initialized = true;
  PeerError error;
  EapAttributes attributes{};
  _active = !EapHostPeerBeginSession(kFlags, type, &attributes, nullptr, blob.size, blob.bytes,
                                    0, nullptr, 1398, nullptr, nullptr, nullptr, &_session, &error.ptr);
  return _active;
}

void Peer::close() {
  if (_active) {
    PeerError error;
    EapHostPeerEndSession(_session, &error.ptr);
  }
  if (_initialized) EapHostPeerUninitialize();
  _active = _initialized = false;
  _session = 0;
}

// EAP_ATTRIBUTE_TYPE / eatVendorSpecific: the peer's Microsoft send key
// contains the first 32 octets of the MSK. The receive key is not a PMK.
bool client_key(const uint8_t *attr, size_t len, uint8_t pmk[32]) {
  constexpr uint8_t prefix[] = {0, 0, 1, 55, 16, 52, 0, 0, 32};
  if (!attr || len != 56 || std::memcmp(attr, prefix, sizeof(prefix))) return false;
  std::memcpy(pmk, attr + sizeof(prefix), 32);
  return true;
}

bool valid_request(const uint8_t *p, size_t len) {
  if (!p || len < 8 || p[0] < 1 || p[0] > 3 || p[1] != 0) return false;
  const size_t n = (p[2] << 8) | p[3];
  if (n + 4 > len || n != static_cast<size_t>((p[6] << 8) | p[7])) return false;
  return p[4] == 1 ? n >= 5 : (p[4] == 3 || p[4] == 4) && n == 4;
}

Peer::Action Peer::process(const uint8_t *p, size_t len, std::vector<uint8_t> &reply, uint8_t pmk[32]) {
  reply.clear();
  if (!_active || !valid_request(p, len)) return Action::Ignore;
  EapHostPeerResponseAction action{};
  PeerError error;
  if (EapHostPeerProcessReceivedPacket(_session, (p[2] << 8) | p[3], p + 4, &action, &error.ptr))
    return Action::Failed;
  if (p[4] == 4) return Action::Failed;
  switch (action) {
  case EapHostPeerResponseDiscard:
  case EapHostPeerResponseNone:
    return Action::Ignore;
  case EapHostPeerResponseSend: {
    DWORD n = 0;
    BYTE *packet = nullptr;
    PeerError send_error;
    if (EapHostPeerGetSendPacket(_session, &n, &packet, &send_error.ptr) ||
        !packet || n < 4 || n > 1398) return Action::Failed;
    reply = {p[0], 0, static_cast<uint8_t>(n >> 8), static_cast<uint8_t>(n)};
    reply.insert(reply.end(), packet, packet + n);
    return Action::Reply;
  }
  case EapHostPeerResponseResult: {
    EapHostPeerMethodResult result{};
    PeerError result_error;
    const DWORD status = EapHostPeerGetResult(_session, EapHostPeerMethodResultFromMethod,
                                              &result, &result_error.ptr);
    if (result.pEapError && result.pEapError != result_error.ptr) EapHostPeerFreeEapError(result.pEapError);
    if (status || !result.fIsSuccess || !result.pAttribArray || !result.pAttribArray->pAttribs)
      return Action::Failed;
    for (DWORD i = 0; i < result.pAttribArray->dwNumberOfAttributes; ++i) {
      const auto &a = result.pAttribArray->pAttribs[i];
      if (a.eaType == eatVendorSpecific && client_key(a.pValue, a.dwLength, pmk)) return Action::Accepted;
    }
    return Action::Failed;
  }
  default:
    // No interactive certificate exceptions or credentials in the radio service.
    return Action::Failed;
  }
}
} // namespace sta_eap
