// Differential harness for the Djed price helpers that use
// boost::multiprecision::cpp_bin_float_quad in the C++ reference.
//
// The three function bodies below are copied verbatim from
// ../reference/zephyr/src/cryptonote_core/cryptonote_tx_utils.cpp
// (get_stable_coin_price, get_reserve_coin_price, get_yield_coin_price).
// Only the circulating supply lookup is replaced by plain arguments and the
// MWARNING/MDEBUG logging lines are dropped.
//
// Regenerate quad_vectors.txt with:
//   g++ -O2 -std=c++17 quad_harness.cpp -o quad_harness && ./quad_harness > quad_vectors.txt
#include <boost/multiprecision/cpp_bin_float.hpp>
#include <boost/multiprecision/cpp_int.hpp>
#include <cstdint>
#include <cstdio>
#include <limits>

namespace multiprecision = boost::multiprecision;
static const uint64_t COIN = 1000000000000ull;

uint64_t get_stable_coin_price(multiprecision::uint128_t zeph_reserve, multiprecision::uint128_t num_stables, uint64_t oracle_price)
{
    if (oracle_price <= 0) return 0;

    multiprecision::uint128_t rate_128 = COIN;
    rate_128 *= COIN;
    rate_128 /= oracle_price;
    rate_128 -= (rate_128 % 10000);

    if (rate_128 > std::numeric_limits<uint64_t>::max()) {
      rate_128 = 0;
    }
    uint64_t rate = rate_128.convert_to<uint64_t>();

    if (num_stables == 0) {
      return rate;
    }

    // Calculate the reserve ratio
    multiprecision::cpp_bin_float_quad assets = zeph_reserve.convert_to<multiprecision::cpp_bin_float_quad>();
    assets *= oracle_price;
    multiprecision::cpp_bin_float_quad reserve_ratio_atomized = assets / num_stables.convert_to<multiprecision::cpp_bin_float_quad>();
    multiprecision::cpp_bin_float_quad reserve_ratio = reserve_ratio_atomized / COIN;

    if (reserve_ratio < 1.0) {
      zeph_reserve *= COIN;
      multiprecision::uint128_t worst_case_stable_rate = zeph_reserve / num_stables;
      worst_case_stable_rate -= (worst_case_stable_rate % 10000);
      if (worst_case_stable_rate > std::numeric_limits<uint64_t>::max()) {
        worst_case_stable_rate = 0;
      }
      return worst_case_stable_rate.convert_to<uint64_t>();
    }

    return rate;
}

uint64_t get_reserve_coin_price(multiprecision::uint128_t zeph_reserve, multiprecision::uint128_t num_stables, multiprecision::uint128_t num_reserves, uint64_t exchange_rate)
{
    if (exchange_rate <= 0) return 0;

    uint64_t price_r_min = 500000000000;
    if (num_reserves == 0) {
      return price_r_min;
    }

    multiprecision::cpp_bin_float_quad assets = zeph_reserve.convert_to<multiprecision::cpp_bin_float_quad>();
    multiprecision::cpp_bin_float_quad liabilities = num_stables.convert_to<multiprecision::cpp_bin_float_quad>();

    liabilities *= COIN;
    liabilities /= exchange_rate;

    multiprecision::cpp_bin_float_quad equity = assets - liabilities;

    if (equity < 0) {
      return price_r_min;
    }

    equity *= COIN;
    multiprecision::cpp_bin_float_quad reserve_coin_price_float = equity / num_reserves.convert_to<multiprecision::cpp_bin_float_quad>();

    if (reserve_coin_price_float > std::numeric_limits<uint64_t>::max()) {
      return 0;
    }

    uint64_t reserve_coin_price = reserve_coin_price_float.convert_to<uint64_t>();
    reserve_coin_price -= (reserve_coin_price % 10000);

    return std::max(reserve_coin_price, price_r_min);
}

uint64_t get_yield_coin_price(multiprecision::uint128_t num_zyield, multiprecision::uint128_t num_zyield_reserve)
{
    uint64_t price_y_min = 1000000000000;
    if (num_zyield_reserve == 0 || num_zyield == 0) {
      return price_y_min;
    }

    multiprecision::cpp_bin_float_quad zyield_reserve_float = num_zyield_reserve.convert_to<multiprecision::cpp_bin_float_quad>();

    zyield_reserve_float *= COIN;
    multiprecision::cpp_bin_float_quad z_yield_price_float = zyield_reserve_float / num_zyield.convert_to<multiprecision::cpp_bin_float_quad>();

    if (z_yield_price_float > std::numeric_limits<uint64_t>::max()) {
      return 0;
    }

    uint64_t yield_coin_price = z_yield_price_float.convert_to<uint64_t>();
    yield_coin_price -= (yield_coin_price % 10000);

    return yield_coin_price;
}

// (uint64_t) cast of a uint128_t, as used by get_reserve_info for the moving
// average reserve ratio input (ZR-27).
uint64_t cast_u128_to_u64(multiprecision::uint128_t value) { return (uint64_t)value; }

static uint64_t state = 0x9e3779b97f4a7c15ull;
static uint64_t next() {
    state ^= state << 13; state ^= state >> 7; state ^= state << 17; return state;
}
// A value with a random bit length in [lo, hi].
static uint64_t scaled(int lo, int hi) {
    int bits = lo + (int)(next() % (uint64_t)(hi - lo + 1));
    uint64_t v = next();
    if (bits >= 64) return v;
    v &= ((1ull << bits) - 1);
    v |= (1ull << (bits - 1));
    return v;
}
static uint64_t price() {
    switch (next() % 4) {
        case 0: return scaled(30, 44);        // realistic oracle prices
        case 1: return scaled(1, 64);         // anything
        case 2: return (next() % 100000000) * 10000 + 10000; // quantised
        default: return scaled(36, 42);
    }
}

int main() {
    using u128 = multiprecision::uint128_t;
    // stable: zeph stables price
    for (int i = 0; i < 400; i++) {
        uint64_t p = price();
        uint64_t s = scaled(1, 64);
        uint64_t z;
        if (i % 2 == 0) {
            // around the peg: zeph * p close to s * COIN
            u128 target = u128(s) * COIN / (p ? p : 1);
            int64_t delta = (int64_t)(next() % 9) - 4;
            u128 zz = target + delta;
            if (zz > std::numeric_limits<uint64_t>::max()) zz = std::numeric_limits<uint64_t>::max();
            z = zz.convert_to<uint64_t>();
        } else {
            z = scaled(1, 64);
        }
        if (i % 37 == 0) s = 0;
        if (i % 41 == 0) p = 0;
        printf("stable %llu %llu %llu %llu\n", (unsigned long long)z, (unsigned long long)s, (unsigned long long)p,
               (unsigned long long)get_stable_coin_price(z, s, p));
    }
    // reserve: zeph stables reserves rate
    for (int i = 0; i < 600; i++) {
        uint64_t rate = price();
        uint64_t z = scaled(1, 64);
        uint64_t s = scaled(1, 64);
        uint64_t r = scaled(1, 64);
        if (i % 3 == 0) {
            // equity close to zero: zeph ~ s * COIN / rate
            u128 target = u128(s) * COIN / (rate ? rate : 1);
            int64_t delta = (int64_t)(next() % 9) - 4;
            u128 zz = target + delta;
            if (zz > std::numeric_limits<uint64_t>::max()) zz = std::numeric_limits<uint64_t>::max();
            z = zz.convert_to<uint64_t>();
        }
        if (i % 5 == 1) { z = scaled(55, 63); s = scaled(50, 58); r = scaled(50, 64); rate = scaled(36, 42); }
        if (i % 43 == 0) r = 0;
        if (i % 47 == 0) s = 0;
        if (i % 53 == 0) rate = 0;
        printf("reserve %llu %llu %llu %llu %llu\n", (unsigned long long)z, (unsigned long long)s, (unsigned long long)r,
               (unsigned long long)rate, (unsigned long long)get_reserve_coin_price(z, s, r, rate));
    }
    // yield: yield_coins yield_reserve
    for (int i = 0; i < 400; i++) {
        uint64_t yc = scaled(1, 64);
        uint64_t yr = scaled(1, 64);
        if (i % 4 == 1) { yc = scaled(50, 58); yr = scaled(50, 58); }
        if (i % 4 == 2) { yc = scaled(1, 30); yr = scaled(50, 64); }
        if (i % 31 == 0) yc = 0;
        if (i % 29 == 0) yr = 0;
        printf("yield %llu %llu %llu\n", (unsigned long long)yc, (unsigned long long)yr,
               (unsigned long long)get_yield_coin_price(yc, yr));
    }
    // Hand picked audit cases (ZEPH-RS-04).
    printf("yield %llu %llu %llu\n", 10000000000000001ull, 20000000000000001ull,
           (unsigned long long)get_yield_coin_price(10000000000000001ull, 20000000000000001ull));
    {
        uint64_t s = 1ull << 61, p = 1500000000000ull;
        u128 target = u128(s) * COIN / p;
        for (int d = -3; d <= 3; d++) {
            uint64_t z = (target + d).convert_to<uint64_t>();
            printf("stable %llu %llu %llu %llu\n", (unsigned long long)z, (unsigned long long)s, (unsigned long long)p,
                   (unsigned long long)get_stable_coin_price(z, s, p));
        }
        // zeph * p exactly one unit below stables * COIN.
        uint64_t p2 = 1000000000000ull;
        uint64_t z2 = (1ull << 61) - 1;
        printf("stable %llu %llu %llu %llu\n", (unsigned long long)z2, (unsigned long long)(1ull << 61), (unsigned long long)p2,
               (unsigned long long)get_stable_coin_price(z2, 1ull << 61, p2));
    }
    printf("reserve %llu %llu %llu %llu %llu\n", 18446744073709551615ull, 0ull, 1ull, 1000000000000ull,
           (unsigned long long)get_reserve_coin_price(std::numeric_limits<uint64_t>::max(), 0, 1, 1000000000000ull));
    printf("yield %llu %llu %llu\n", 1ull, 18446744073709551615ull,
           (unsigned long long)get_yield_coin_price(1, std::numeric_limits<uint64_t>::max()));
    // ZR-27 cast semantics.
    u128 big = (u128(1) << 64) + 5;
    printf("cast %s %llu\n", big.str().c_str(), (unsigned long long)cast_u128_to_u64(big));
    return 0;
}
