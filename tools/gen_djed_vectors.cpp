// Reference Djed vector generator.
//
// The conversion and moving-average functions below are verbatim ports of
// ../reference/zephyr/src/cryptonote_core/cryptonote_tx_utils.cpp, with logging
// removed. The program prints the scenario array consumed by
// tools/extract_vectors.py.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

typedef unsigned __int128 uint128_t;

namespace {

const uint64_t COIN = 1000000000000ULL;
const size_t WINDOW = 719;

struct pricing_record {
  uint64_t spot = 0;
  uint64_t moving_average = 0;
  uint64_t stable = 0;
  uint64_t stable_ma = 0;
  uint64_t reserve = 0;
  uint64_t reserve_ma = 0;
  uint64_t reserve_ratio = 0;
  uint64_t reserve_ratio_ma = 0;
  uint64_t yield_price = 0;
  uint64_t timestamp = 0;
};

uint64_t quantize(uint128_t value) { return static_cast<uint64_t>(value - (value % 10000)); }

uint64_t to_u64(uint128_t value) {
  if (value > std::numeric_limits<uint64_t>::max()) return 0;
  return static_cast<uint64_t>(value);
}

uint64_t moving_average_price(const std::vector<pricing_record>& history, uint64_t spot_price) {
  if (history.size() < WINDOW) return 0;
  uint64_t sum = 0;
  int first_pr_index = static_cast<int>(history.size()) - WINDOW;
  for (int i = static_cast<int>(history.size()) - 1; i >= first_pr_index; i--) {
    sum += history[static_cast<size_t>(i)].spot;
  }
  uint64_t moving_average = (sum + spot_price) / 720;
  moving_average -= (moving_average % 10000);
  return moving_average;
}

uint64_t moving_average_stable(const std::vector<pricing_record>& history, uint64_t stable_price) {
  if (history.size() < WINDOW) return 0;
  uint64_t sum = 0;
  int first_pr_index = static_cast<int>(history.size()) - WINDOW;
  for (int i = static_cast<int>(history.size()) - 1; i >= first_pr_index; i--) {
    sum += history[static_cast<size_t>(i)].stable;
  }
  uint64_t moving_average = (sum + stable_price) / 720;
  moving_average -= (moving_average % 10000);
  return moving_average;
}

uint64_t moving_average_reserve(const std::vector<pricing_record>& history, uint64_t reserve_price) {
  if (history.size() < WINDOW) return 0;
  uint64_t sum = 0;
  int first_pr_index = static_cast<int>(history.size()) - WINDOW;
  for (int i = static_cast<int>(history.size()) - 1; i >= first_pr_index; i--) {
    sum += history[static_cast<size_t>(i)].reserve;
  }
  uint64_t moving_average = (sum + reserve_price) / 720;
  moving_average -= (moving_average % 10000);
  return moving_average;
}

uint64_t moving_average_reserve_ratio(const std::vector<pricing_record>& history,
                                      uint64_t reserve_ratio) {
  if (history.size() < WINDOW) return 0;
  uint64_t sum = 0;
  int first_pr_index = static_cast<int>(history.size()) - WINDOW;
  for (int i = static_cast<int>(history.size()) - 1; i >= first_pr_index; i--) {
    sum += history[static_cast<size_t>(i)].reserve_ratio;
  }
  uint64_t moving_average = (sum + reserve_ratio) / 720;
  moving_average -= (moving_average % 10000);
  return moving_average;
}

uint64_t zeph_to_zephrsv(uint64_t amount, const pricing_record& pr, uint8_t hf_version) {
  uint128_t amount_128 = amount;
  uint128_t reserve_coin_price = std::max(pr.reserve, pr.reserve_ma);
  uint128_t rate_128 = COIN;
  rate_128 *= COIN;
  rate_128 /= reserve_coin_price;
  uint128_t conversion_fee = 0;
  if (hf_version >= 5) {
    conversion_fee = rate_128 / 100;
  }
  rate_128 -= conversion_fee;
  rate_128 -= (rate_128 % 10000);
  uint128_t reserve_amount_128 = amount_128 * rate_128;
  reserve_amount_128 /= COIN;
  return to_u64(reserve_amount_128);
}

uint64_t zephrsv_to_zeph(uint64_t amount, const pricing_record& pr, uint8_t hf_version) {
  uint128_t amount_128 = amount;
  uint128_t reserve_coin_price = std::min(pr.reserve, pr.reserve_ma);
  uint128_t conversion_fee = 0;
  if (hf_version >= 5) {
    conversion_fee = reserve_coin_price / 100;       // 1% fee
  } else {
    conversion_fee = (reserve_coin_price * 2) / 100; // 2% fee
  }
  reserve_coin_price -= conversion_fee;
  reserve_coin_price -= (reserve_coin_price % 10000);
  uint128_t reserve_amount_128 = amount_128 * reserve_coin_price;
  reserve_amount_128 /= COIN;
  return to_u64(reserve_amount_128);
}

uint64_t zeph_to_zephusd(uint64_t amount, const pricing_record& pr, uint8_t hf_version) {
  uint128_t amount_128 = amount;
  uint128_t exchange_128 = std::max(pr.stable, pr.stable_ma);
  uint128_t rate_128 = COIN;
  rate_128 *= COIN;
  rate_128 /= exchange_128;
  uint128_t conversion_fee = 0;
  if (hf_version >= 5) {
    conversion_fee = rate_128 / 1000;
  } else {
    conversion_fee = (rate_128 * 2) / 100;
  }
  rate_128 -= conversion_fee;
  rate_128 -= (rate_128 % 10000);
  uint128_t stable_128 = amount_128 * rate_128;
  stable_128 /= COIN;
  return to_u64(stable_128);
}

uint64_t zephusd_to_zeph(uint64_t amount, const pricing_record& pr, uint8_t hf_version) {
  uint128_t stable_128 = amount;
  uint128_t exchange_128 = std::min(pr.stable, pr.stable_ma);
  uint128_t conversion_fee = 0;
  if (hf_version >= 5) {
    conversion_fee = exchange_128 / 1000;
  } else {
    conversion_fee = (exchange_128 * 2) / 100;
  }
  exchange_128 -= conversion_fee;
  exchange_128 -= (exchange_128 % 10000);
  uint128_t zeph_128 = stable_128 * exchange_128;
  zeph_128 /= COIN;
  return to_u64(zeph_128);
}

uint64_t zephusd_to_zyield(uint64_t amount, const pricing_record& pr) {
  uint128_t amount_128 = amount;
  uint128_t rate_128 = COIN;
  rate_128 *= COIN;
  rate_128 /= pr.yield_price;
  uint128_t conversion_fee = rate_128 / 1000;
  rate_128 -= conversion_fee;
  rate_128 -= (rate_128 % 10000);
  uint128_t zyield_amount_128 = amount_128 * rate_128;
  zyield_amount_128 /= COIN;
  return to_u64(zyield_amount_128);
}

uint64_t zyield_to_zephusd(uint64_t amount, const pricing_record& pr) {
  uint128_t amount_128 = amount;
  uint128_t yield_coin_price = pr.yield_price;
  uint128_t conversion_fee = yield_coin_price / 1000;
  yield_coin_price -= conversion_fee;
  yield_coin_price -= (yield_coin_price % 10000);
  uint128_t zephusd_amount_128 = amount_128 * yield_coin_price;
  zephusd_amount_128 /= COIN;
  return to_u64(zephusd_amount_128);
}

uint64_t zeph_to_asset_fee(uint64_t zeph_fee, uint64_t exchange_rate) {
  uint128_t zeph_fee_128 = zeph_fee;
  uint128_t rate_128 = COIN;
  rate_128 *= COIN;
  rate_128 /= exchange_rate;
  rate_128 -= (rate_128 % 10000);
  uint128_t asset_fee = zeph_fee_128 * rate_128;
  asset_fee /= COIN;
  return to_u64(asset_fee);
}

uint64_t asset_to_zeph_fee(uint64_t asset_fee, uint64_t exchange_rate) {
  uint128_t asset_fee_128 = asset_fee;
  uint128_t zeph_fee = asset_fee_128 * exchange_rate;
  zeph_fee /= COIN;
  return to_u64(zeph_fee);
}

uint64_t pr_reserve_ratio(uint64_t zeph, uint64_t stables, uint64_t price) {
  if (stables == 0) return 0;
  uint128_t assets = static_cast<uint128_t>(zeph) * price;
  uint128_t ratio = assets / stables;
  ratio -= (ratio % 10000);
  return to_u64(ratio);
}

double spot_reserve_ratio(uint64_t zeph, uint64_t stables, uint64_t price) {
  if (zeph == 0 && stables == 0) return 0;
  if (stables == 0) return std::numeric_limits<double>::infinity();
  long double assets = static_cast<long double>(zeph) * price;
  return static_cast<double>(assets / stables / COIN);
}

struct supply {
  uint64_t zeph = 0;
  uint64_t stables = 0;
  uint64_t reserves = 0;
  uint64_t yield_coins = 0;
  uint64_t yield_reserve = 0;
};

std::string pr_json(const pricing_record& pr) {
  char buffer[1024];
  snprintf(buffer, sizeof(buffer),
           "{\"spot\":%llu,\"moving_average\":%llu,\"stable\":%llu,\"stable_ma\":%llu,"
           "\"reserve\":%llu,\"reserve_ma\":%llu,\"reserve_ratio\":%llu,"
           "\"reserve_ratio_ma\":%llu,\"yield_price\":%llu,\"timestamp\":%llu,"
           "\"signature\":\"%0128d\"}",
           static_cast<unsigned long long>(pr.spot),
           static_cast<unsigned long long>(pr.moving_average),
           static_cast<unsigned long long>(pr.stable),
           static_cast<unsigned long long>(pr.stable_ma),
           static_cast<unsigned long long>(pr.reserve),
           static_cast<unsigned long long>(pr.reserve_ma),
           static_cast<unsigned long long>(pr.reserve_ratio),
           static_cast<unsigned long long>(pr.reserve_ratio_ma),
           static_cast<unsigned long long>(pr.yield_price),
           static_cast<unsigned long long>(pr.timestamp), 0);
  return std::string(buffer);
}

std::string supply_json(const supply& s) {
  char buffer[512];
  snprintf(buffer, sizeof(buffer),
           "{\"zeph\":%llu,\"stables\":%llu,\"reserves\":%llu,\"yield_coins\":%llu,"
           "\"yield_reserve\":%llu}",
           static_cast<unsigned long long>(s.zeph),
           static_cast<unsigned long long>(s.stables),
           static_cast<unsigned long long>(s.reserves),
           static_cast<unsigned long long>(s.yield_coins),
           static_cast<unsigned long long>(s.yield_reserve));
  return std::string(buffer);
}

std::string history_json(const std::vector<pricing_record>& history) {
  std::string json = "{\"spot\":[";
  for (size_t i = 0; i < history.size(); ++i) {
    if (i) json += ",";
    json += std::to_string(history[i].spot);
  }
  json += "],\"stable\":[";
  for (size_t i = 0; i < history.size(); ++i) {
    if (i) json += ",";
    json += std::to_string(history[i].stable);
  }
  json += "],\"reserve\":[";
  for (size_t i = 0; i < history.size(); ++i) {
    if (i) json += ",";
    json += std::to_string(history[i].reserve);
  }
  json += "],\"reserve_ratio\":[";
  for (size_t i = 0; i < history.size(); ++i) {
    if (i) json += ",";
    json += std::to_string(history[i].reserve_ratio);
  }
  json += "]}";
  return json;
}

std::string scenario_json(const std::string& name, uint8_t hf, uint64_t amount,
                          uint64_t fee_rate, const pricing_record& pr, const supply& s,
                          const std::vector<pricing_record>& history) {
  std::string json = "{\"name\":\"" + name + "\",\"hf_version\":" +
                     std::to_string(static_cast<unsigned>(hf)) +
                     ",\"amount\":" + std::to_string(amount) +
                     ",\"fee_exchange_rate\":" + std::to_string(fee_rate) +
                     ",\"pricing_record\":" + pr_json(pr) +
                     ",\"supply\":" + supply_json(s) +
                     ",\"history\":" + history_json(history) + ",\"expected\":{";
  char values[2048];
  snprintf(values, sizeof(values),
           "\"moving_average_price\":%llu,\"moving_average_stable\":%llu,"
           "\"moving_average_reserve\":%llu,\"moving_average_reserve_ratio\":%llu,"
           "\"zeph_to_zephrsv\":%llu,\"zephrsv_to_zeph\":%llu,"
           "\"zeph_to_zephusd\":%llu,\"zephusd_to_zeph\":%llu,"
           "\"zephusd_to_zyield\":%llu,\"zyield_to_zephusd\":%llu,"
           "\"zeph_to_asset_fee\":%llu,\"asset_to_zeph_fee\":%llu,"
           "\"pr_reserve_ratio\":%llu,\"spot_reserve_ratio\":%.17g,"
           "\"ma_reserve_ratio\":%.17g}}",
           static_cast<unsigned long long>(moving_average_price(history, pr.spot)),
           static_cast<unsigned long long>(moving_average_stable(history, pr.stable)),
           static_cast<unsigned long long>(moving_average_reserve(history, pr.reserve)),
           static_cast<unsigned long long>(moving_average_reserve_ratio(history, pr.reserve_ratio)),
           static_cast<unsigned long long>(zeph_to_zephrsv(amount, pr, hf)),
           static_cast<unsigned long long>(zephrsv_to_zeph(amount, pr, hf)),
           static_cast<unsigned long long>(zeph_to_zephusd(amount, pr, hf)),
           static_cast<unsigned long long>(zephusd_to_zeph(amount, pr, hf)),
           static_cast<unsigned long long>(zephusd_to_zyield(amount, pr)),
           static_cast<unsigned long long>(zyield_to_zephusd(amount, pr)),
           static_cast<unsigned long long>(zeph_to_asset_fee(amount, fee_rate)),
           static_cast<unsigned long long>(asset_to_zeph_fee(amount, fee_rate)),
           static_cast<unsigned long long>(pr_reserve_ratio(s.zeph, s.stables, pr.spot)),
           spot_reserve_ratio(s.zeph, s.stables, pr.spot),
           spot_reserve_ratio(s.zeph, s.stables, pr.moving_average));
  json += values;
  return json;
}

}  // namespace

int main() {
  std::vector<pricing_record> history;
  history.reserve(WINDOW);
  for (size_t i = 0; i < WINDOW; ++i) {
    pricing_record pr;
    pr.spot = 80000000000ULL + i * 10000000ULL;
    pr.stable = 11000000000000ULL + i * 1000000ULL;
    pr.reserve = 600000000000ULL + i * 100000ULL;
    pr.reserve_ratio = 5000000000000ULL + i * 100000ULL;
    history.push_back(pr);
  }

  pricing_record live;
  live.spot = 87762250000ULL;
  live.moving_average = 88429740000ULL;
  live.stable = 11394420720000ULL;
  live.stable_ma = 11314541760000ULL;
  live.reserve = 601554890000ULL;
  live.reserve_ma = 602268440000ULL;
  live.reserve_ratio = 5796129660000ULL;
  live.reserve_ratio_ma = 5839929620000ULL;
  live.yield_price = 2101927600000ULL;
  live.timestamp = 1796680031ULL;

  supply live_supply;
  live_supply.zeph = 3635129471599486210ULL;
  live_supply.stables = 55041401635155725ULL;
  live_supply.reserves = 5000312232788411284ULL;
  live_supply.yield_coins = 10416443360938343ULL;
  live_supply.yield_reserve = 21894643350838054ULL;

  pricing_record legacy = live;
  legacy.spot = 90000000000ULL;
  legacy.moving_average = 88000000000ULL;
  legacy.stable = 11100000000000ULL;
  legacy.stable_ma = 11200000000000ULL;
  legacy.reserve = 550000000000ULL;
  legacy.reserve_ma = 560000000000ULL;

  supply small_supply;
  small_supply.zeph = 1000000000000000ULL;
  small_supply.stables = 50000000000000ULL;
  small_supply.reserves = 1000000000000ULL;

  printf("[");
  printf("%s,", scenario_json("hf11_live_snapshot", 11, 100000000000000ULL, 11314541760000ULL,
                              live, live_supply, history)
                   .c_str());
  printf("%s,", scenario_json("hf5_conversion_fees", 5, 123456789ULL, 560000000000ULL, legacy,
                              live_supply, history)
                   .c_str());
  printf("%s,", scenario_json("hf4_legacy_fees", 4, 987654321ULL, 11200000000000ULL, legacy,
                              small_supply, history)
                   .c_str());
  printf("%s", scenario_json("hf11_small_supply", 11, 1ULL, 1000000000000ULL, live, small_supply,
                             history)
                  .c_str());
  printf("]\n");
  return 0;
}
