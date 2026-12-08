// Reference wallet vector generator.
//
// Compiles against the read-only C++ Zephyr crypto-ops and keccak sources and
// prints the raw key material consumed by tools/extract_vectors.py. Addresses
// are encoded by the Python extractor with the same base58 routine used by the
// C++ reference, validated against the known address in
// tests/unit_tests/base58.cpp.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "crypto-ops.h"
#include "keccak.h"

namespace {

void hash_keccak(const void* data, size_t len, unsigned char* out) {
  keccak(static_cast<const uint8_t*>(data), len, out, 32);
}

std::string hex(const unsigned char* data, size_t len) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(digits[data[i] >> 4]);
    out.push_back(digits[data[i] & 0x0f]);
  }
  return out;
}

std::string hex32(const unsigned char* data) { return hex(data, 32); }

void write_varint(std::string& out, uint64_t value) {
  while (value >= 0x80) {
    out.push_back(static_cast<char>((value & 0x7f) | 0x80));
    value >>= 7;
  }
  out.push_back(static_cast<char>(value));
}

void hash_to_scalar(const void* data, size_t len, unsigned char* out) {
  hash_keccak(data, len, out);
  sc_reduce32(out);
}

void public_from_secret(const unsigned char* secret, unsigned char* out) {
  ge_p3 point;
  ge_scalarmult_base(&point, secret);
  ge_p3_tobytes(out, &point);
}

void point_add(const unsigned char* a, const unsigned char* b, unsigned char* out) {
  ge_p3 pa;
  ge_p3 pb;
  ge_cached cached;
  ge_p1p1 sum;
  ge_p2 result;
  ge_frombytes_vartime(&pa, a);
  ge_frombytes_vartime(&pb, b);
  ge_p3_to_cached(&cached, &pb);
  ge_add(&sum, &pa, &cached);
  ge_p1p1_to_p2(&result, &sum);
  ge_tobytes(out, &result);
}

void scalar_multiply(const unsigned char* secret, const unsigned char* point_bytes,
                     unsigned char* out) {
  ge_p3 point;
  ge_p2 result;
  ge_frombytes_vartime(&point, point_bytes);
  ge_scalarmult(&result, secret, &point);
  ge_tobytes(out, &result);
}

void hash_to_ec(const unsigned char* pub, unsigned char* out) {
  unsigned char hash[32];
  hash_keccak(pub, 32, hash);
  ge_p2 point;
  ge_p1p1 point2;
  ge_p3 point3;
  ge_fromfe_frombytes_vartime(&point, hash);
  ge_mul8(&point2, &point);
  ge_p1p1_to_p3(&point3, &point2);
  ge_p3_tobytes(out, &point3);
}

void key_image(const unsigned char* pub, const unsigned char* secret, unsigned char* out) {
  unsigned char point[32];
  ge_p3 p3;
  ge_p2 p2;
  hash_to_ec(pub, point);
  ge_frombytes_vartime(&p3, point);
  ge_scalarmult(&p2, secret, &p3);
  ge_tobytes(out, &p2);
}

void derive_output(const unsigned char* derivation, uint64_t index, const unsigned char* base,
                   unsigned char* out, unsigned char* scalar_out) {
  std::string buffer(reinterpret_cast<const char*>(derivation), 32);
  write_varint(buffer, index);
  unsigned char scalar[32];
  hash_to_scalar(buffer.data(), buffer.size(), scalar);
  if (scalar_out != nullptr) {
    memcpy(scalar_out, scalar, 32);
  }
  unsigned char scalar_point[32];
  public_from_secret(scalar, scalar_point);
  point_add(base, scalar_point, out);
}

unsigned char view_tag(const unsigned char* derivation, uint64_t index) {
  std::string buffer(reinterpret_cast<const char*>("view_tag"), 8);
  buffer.append(reinterpret_cast<const char*>(derivation), 32);
  write_varint(buffer, index);
  unsigned char hash[32];
  hash_keccak(buffer.data(), buffer.size(), hash);
  return hash[0];
}

void generate_derivation(const unsigned char* pub, const unsigned char* secret,
                         unsigned char* out) {
  ge_p3 point;
  ge_p2 shared;
  ge_p1p1 doubled;
  ge_p2 result;
  ge_frombytes_vartime(&point, pub);
  ge_scalarmult(&shared, secret, &point);
  ge_mul8(&doubled, &shared);
  ge_p1p1_to_p2(&result, &doubled);
  ge_tobytes(out, &result);
}

std::string output_json(uint64_t index, const unsigned char* derivation,
                        const unsigned char* base, const unsigned char* base_secret,
                        bool add_base) {
  unsigned char out[32];
  unsigned char scalar[32];
  derive_output(derivation, index, base, out, scalar);
  unsigned char secret[32];
  if (add_base) {
    sc_add(secret, base_secret, scalar);
  } else {
    memcpy(secret, scalar, 32);
  }
  unsigned char image[32];
  key_image(out, secret, image);
  char buffer[512];
  snprintf(buffer, sizeof(buffer),
           "{\"index\":%llu,\"derivation\":\"%s\",\"public_key\":\"%s\","
           "\"view_tag\":%u,\"key_image\":\"%s\"}",
           static_cast<unsigned long long>(index), hex32(derivation).c_str(),
           hex32(out).c_str(), static_cast<unsigned>(view_tag(derivation, index)),
           hex32(image).c_str());
  return std::string(buffer);
}

std::string ecdh_json(const char* asset, uint64_t index, const unsigned char* derivation,
                      const unsigned char* base, uint64_t amount) {
  unsigned char shared[32];
  unsigned char ignored[32];
  derive_output(derivation, index, base, ignored, shared);

  unsigned char factor_input[38];
  memcpy(factor_input, "amount", 6);
  memcpy(factor_input + 6, shared, 32);
  unsigned char factor[32];
  hash_keccak(factor_input, sizeof(factor_input), factor);

  unsigned char masked[8];
  for (size_t i = 0; i < 8; ++i) {
    masked[i] = static_cast<unsigned char>((amount >> (8 * i)) & 0xff) ^ factor[i];
  }

  unsigned char mask_input[47];
  memcpy(mask_input, "commitment_mask", 15);
  memcpy(mask_input + 15, shared, 32);
  unsigned char mask[32];
  hash_to_scalar(mask_input, sizeof(mask_input), mask);

  char buffer[512];
  snprintf(buffer, sizeof(buffer),
           "{\"asset\":\"%s\",\"index\":%llu,\"masked_amount\":\"%s\","
           "\"amount\":%llu,\"mask\":\"%s\"}",
           asset, static_cast<unsigned long long>(index), hex(masked, 8).c_str(),
           static_cast<unsigned long long>(amount), hex32(mask).c_str());
  return std::string(buffer);
}

}  // namespace

int main() {
  const unsigned char spend_secret[32] = {
      0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
      0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
      0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x0f};
  const unsigned char view_secret[32] = {
      0x0f, 0x1e, 0x1d, 0x1c, 0x1b, 0x1a, 0x19, 0x18, 0x17, 0x16, 0x15,
      0x14, 0x13, 0x12, 0x11, 0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a,
      0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00};
  const unsigned char tx_secret[32] = {
      0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
      0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
      0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x0e};

  unsigned char spend_public[32];
  unsigned char view_public[32];
  unsigned char tx_public[32];
  public_from_secret(spend_secret, spend_public);
  public_from_secret(view_secret, view_public);
  public_from_secret(tx_secret, tx_public);

  const uint32_t major = 0;
  const uint32_t minor = 1;
  std::string sub_buffer(reinterpret_cast<const char*>("SubAddr\0"), 8);
  sub_buffer.append(reinterpret_cast<const char*>(view_secret), 32);
  for (int i = 0; i < 4; ++i) {
    sub_buffer.push_back(static_cast<char>((major >> (8 * i)) & 0xff));
  }
  for (int i = 0; i < 4; ++i) {
    sub_buffer.push_back(static_cast<char>((minor >> (8 * i)) & 0xff));
  }
  unsigned char m[32];
  hash_to_scalar(sub_buffer.data(), sub_buffer.size(), m);
  unsigned char m_public[32];
  public_from_secret(m, m_public);
  unsigned char d[32];
  point_add(spend_public, m_public, d);
  unsigned char c[32];
  scalar_multiply(view_secret, d, c);
  unsigned char sub_secret[32];
  sc_add(sub_secret, spend_secret, m);

  unsigned char derivation[32];
  generate_derivation(tx_public, view_secret, derivation);
  unsigned char sub_derivation[32];
  generate_derivation(tx_public, view_secret, sub_derivation);

  char head[1024];
  snprintf(head, sizeof(head),
           "{\"spend_secret\":\"%s\",\"view_secret\":\"%s\",\"tx_secret\":\"%s\","
           "\"spend_public\":\"%s\",\"view_public\":\"%s\",\"tx_public\":\"%s\","
           "\"subaddresses\":[{\"major\":0,\"minor\":1,\"spend_public\":\"%s\","
           "\"view_public\":\"%s\"}],\"primary_outputs\":[",
           hex32(spend_secret).c_str(), hex32(view_secret).c_str(),
           hex32(tx_secret).c_str(), hex32(spend_public).c_str(),
           hex32(view_public).c_str(), hex32(tx_public).c_str(), hex32(d).c_str(),
           hex32(c).c_str());
  std::string json(head);
  json += output_json(0, derivation, spend_public, spend_secret, true);
  json += ",";
  json += output_json(1, derivation, spend_public, spend_secret, true);
  json += "],\"subaddress_outputs\":[";
  json += output_json(0, sub_derivation, d, sub_secret, true);
  json += ",";
  json += output_json(1, sub_derivation, d, sub_secret, true);
  json += "],\"ecdh_outputs\":[";
  json += ecdh_json("ZPH", 0, derivation, spend_public, 1000000000000ULL);
  json += ",";
  json += ecdh_json("ZSD", 1, derivation, spend_public, 2000000000000ULL);
  json += ",";
  json += ecdh_json("ZRS", 2, derivation, spend_public, 3000000000000ULL);
  json += ",";
  json += ecdh_json("ZYS", 3, derivation, spend_public, 4000000000000ULL);
  json += "]}";
  printf("%s\n", json.c_str());
  return 0;
}
