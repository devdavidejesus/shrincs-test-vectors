// Driver for a C++ implementation of SHRINCS verification with the interface of
// src/crypto/shrincs.h in bitcoin-hashcover/bitcoin:
//   bool shrincs::Verify(message, sig, ctx, pubkey)  (std::span<const unsigned char> each)
//   size_t shrincs::SignatureSize(uint8_t indicator)
// Reads the lines written by ximpl/flatten_verify.py from stdin
// ("id<TAB>pubkey<TAB>msg<TAB>ctx<TAB>sig<TAB>expected", hex fields, possibly empty)
// and prints one line per case: "OK|MISMATCH<TAB>id<TAB>expected<TAB>got", or
// "MALFORMED<TAB>id". The exit status is 0 only if every case matches.
//
// A valid case that verifies must also pass the checks that the reference_vectors
// and signature_size tests of src/test/shrincs_tests.cpp apply to each valid
// vector (as of bitcoin-hashcover/bitcoin 9324d89, unchanged at 4c336d6): its
// size, and the rejection of changed signatures, keys, messages and contexts.
// A failure is reported as "MISMATCH<TAB>id<TAB>1<TAB>1<TAB>check".
#include <crypto/shrincs.h>

#include <iostream>
#include <span>
#include <sstream>
#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

static bool FromHex(const std::string& s, Bytes& out)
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

// The checks of src/test/shrincs_tests.cpp for a valid vector. Returns the name of
// the first check that fails, or an empty string.
static std::string DerivedChecks(const Bytes& msg, const Bytes& sig, const Bytes& ctx, const Bytes& pubkey)
{
    using shrincs::Verify;
    if (!(sig.size() == shrincs::STATELESS_SIGNATURE_SIZE ||
          (sig.size() >= shrincs::STATEFUL_SIGNATURE_SIZE_MIN && sig.size() <= shrincs::STATEFUL_SIGNATURE_SIZE_MAX))) {
        return "signature size out of range";
    }
    if (shrincs::SignatureSize(sig[0]) != sig.size()) return "SignatureSize(indicator)";
    const size_t step{sig.size() == shrincs::STATELESS_SIGNATURE_SIZE ? size_t{97} : size_t{7}};
    for (size_t pos = 0; pos < sig.size(); pos += (pos < 32 ? 1 : step)) {
        auto bad{sig};
        bad[pos] ^= static_cast<unsigned char>(1 << (pos % 8));
        if (Verify(msg, bad, ctx, pubkey)) return "signature byte " + std::to_string(pos) + " flipped";
    }
    for (size_t pos = 0; pos < pubkey.size(); ++pos) {
        auto bad{pubkey};
        bad[pos] ^= 0x80;
        if (Verify(msg, sig, ctx, bad)) return "pubkey byte " + std::to_string(pos) + " flipped";
    }
    for (const size_t cut : {size_t{1}, size_t{16}, sig.size() - 1, sig.size()}) {
        if (Verify(msg, std::span{sig}.first(sig.size() - cut), ctx, pubkey)) {
            return "signature shortened by " + std::to_string(cut);
        }
    }
    auto longer{sig};
    longer.push_back(0);
    if (Verify(msg, longer, ctx, pubkey)) return "signature extended by 1";
    longer.resize(sig.size() + 16);
    if (Verify(msg, longer, ctx, pubkey)) return "signature extended by 16";
    auto other_msg{msg};
    other_msg.push_back(0);
    if (Verify(other_msg, sig, ctx, pubkey)) return "message extended";
    auto other_ctx{ctx};
    if (other_ctx.size() < shrincs::CONTEXT_SIZE_MAX) {
        other_ctx.push_back(0);
    } else {
        other_ctx.back() ^= 1;
    }
    if (Verify(msg, sig, other_ctx, pubkey)) return "context changed";
    // The guard keeps first(47) defined for a key of another size (the tests use 48-byte keys only).
    if (pubkey.size() == shrincs::PUBKEY_SIZE && Verify(msg, sig, ctx, std::span{pubkey}.first(47))) {
        return "pubkey shortened";
    }
    return {};
}

int main()
{
    std::string line;
    size_t total{0}, mismatches{0}, malformed{0}, derived{0};
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        std::vector<std::string> f;
        std::stringstream ss{line};
        std::string field;
        while (std::getline(ss, field, '\t')) f.push_back(field);
        if (line.back() == '\t') f.emplace_back();
        Bytes pk, msg, ctx, sig;
        if (f.size() != 6 || !FromHex(f[1], pk) || !FromHex(f[2], msg) || !FromHex(f[3], ctx) || !FromHex(f[4], sig) ||
            (f[5] != "0" && f[5] != "1")) {
            ++malformed;
            std::cout << "MALFORMED\t" << (f.empty() ? "" : f[0]) << "\n";
            continue;
        }
        const bool expected{f[5] == "1"};
        const bool got{shrincs::Verify(msg, sig, ctx, pk)};
        ++total;
        if (got != expected) {
            ++mismatches;
            std::cout << "MISMATCH\t" << f[0] << "\t" << expected << "\t" << got << "\n";
            continue;
        }
        if (expected) {
            ++derived;
            const std::string failed{DerivedChecks(msg, sig, ctx, pk)};
            if (!failed.empty()) {
                ++mismatches;
                std::cout << "MISMATCH\t" << f[0] << "\t1\t1\t" << failed << "\n";
                continue;
            }
        }
        std::cout << "OK\t" << f[0] << "\t" << expected << "\t" << got << "\n";
    }
    std::cerr << total << " cases (" << derived << " valid with derived checks), " << mismatches << " mismatches, "
              << malformed << " malformed\n";
    return (mismatches == 0 && malformed == 0 && total > 0) ? 0 : 1;
}
