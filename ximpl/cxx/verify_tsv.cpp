// Driver for a C++ implementation of SHRINCS verification with the interface of
// src/crypto/shrincs.h in bitcoin-hashcover/bitcoin:
//   bool shrincs::Verify(message, sig, ctx, pubkey)  (std::span<const unsigned char> each).
// Reads the lines written by ximpl/flatten_verify.py from stdin
// ("id<TAB>pubkey<TAB>msg<TAB>ctx<TAB>sig<TAB>expected", hex fields, possibly empty)
// and prints one line per case: "OK|MISMATCH<TAB>id<TAB>expected<TAB>got", or
// "MALFORMED<TAB>id". The exit status is 0 only if every case matches.
#include <crypto/shrincs.h>

#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static bool FromHex(const std::string& s, std::vector<unsigned char>& out)
{
    if (s.size() % 2) return false;
    out.clear();
    out.reserve(s.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi{nib(s[i])}, lo{nib(s[i + 1])};
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<unsigned char>(hi << 4 | lo));
    }
    return true;
}

int main()
{
    std::string line;
    size_t total{0}, mismatches{0}, malformed{0};
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        std::vector<std::string> f;
        std::stringstream ss{line};
        std::string field;
        while (std::getline(ss, field, '\t')) f.push_back(field);
        if (line.back() == '\t') f.emplace_back();
        std::vector<unsigned char> pk, msg, ctx, sig;
        if (f.size() != 6 || !FromHex(f[1], pk) || !FromHex(f[2], msg) || !FromHex(f[3], ctx) || !FromHex(f[4], sig) ||
            (f[5] != "0" && f[5] != "1")) {
            ++malformed;
            std::cout << "MALFORMED\t" << (f.empty() ? "" : f[0]) << "\n";
            continue;
        }
        const bool expected{f[5] == "1"};
        const bool got{shrincs::Verify(msg, sig, ctx, pk)};
        ++total;
        if (got != expected) ++mismatches;
        std::cout << (got == expected ? "OK" : "MISMATCH") << "\t" << f[0] << "\t" << expected << "\t" << got << "\n";
    }
    std::cerr << total << " cases, " << mismatches << " mismatches, " << malformed << " malformed\n";
    return (mismatches == 0 && malformed == 0 && total > 0) ? 0 : 1;
}
