// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>
#ifdef MKV_BENCH_OPENSSL
#include <openssl/evp.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <numeric>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace mkv;
using backend::Cipher;
using backend::Ghash;
using Nonce = Gcm::Nonce;
using Tag = Gcm::Tag;
using Key = Key256;
using Clock = std::chrono::steady_clock;
using Operation = std::function<void(const Nonce&, const Byte*, Byte*, std::size_t, Tag&)>;
using Aad = std::span<const Byte>;

// Whether a GHASH implementation is architecture-specific: carryless
// multiplication, or SIMD128 dot products.
bool accelerated(Ghash ghash) { return ghash != Ghash::portable && ghash != Ghash::portable_mul; }

constexpr auto usage =
    "usage: mkv_bench [--packet [--size BYTES] [--cipher NAME]... [--hash NAME]] [seed]";

// Packets per seal_many and open_many call.
constexpr unsigned many_packets = 64;

struct PacketBackends {
    std::vector<Cipher> ciphers;
    Ghash hash = Ghash::automatic;
    std::size_t size = 1400;
};

template <class Backend>
Backend parse_backend(std::string_view value, std::span<const Backend> backends, const char* kind) {
    const auto backend =
        std::ranges::find_if(backends, [=](auto b) { return value == backend::name(b); });
    if (backend == backends.end())
        throw std::invalid_argument(std::string("unknown ") + kind +
                                    " backend: " + std::string(value));
    if (!backend::available(*backend))
        throw std::invalid_argument(std::string(kind) +
                                    " backend unavailable: " + std::string(value));
    return *backend;
}

PacketBackends parse_packet_backends(int& argument, int argc, char** argv) {
    PacketBackends backends;
    while (argument < argc && std::string_view(argv[argument]).starts_with("--")) {
        const std::string_view option(argv[argument++]);
        if (argument == argc || (option != "--cipher" && option != "--hash" && option != "--size"))
            throw std::invalid_argument(usage);
        const std::string_view value(argv[argument++]);
        if (option == "--size") {
            const std::string text(value);
            if (text.empty() || text.size() > 5 ||
                text.find_first_not_of("0123456789") != text.npos || std::stoul(text) == 0 ||
                std::stoul(text) > 65536)
                throw std::invalid_argument("--size must be from 1 to 65536 bytes");
            backends.size = std::stoul(text);
        } else if (option == "--cipher") {
            const auto cipher = parse_backend(value, backend::ciphers(), "cipher");
            if (std::ranges::find(backends.ciphers, cipher) != backends.ciphers.end())
                throw std::invalid_argument("duplicate --cipher: " + std::string(value));
            backends.ciphers.push_back(cipher);
        } else {
            if (backends.hash != Ghash::automatic)
                throw std::invalid_argument("--hash can only be given once");
            backends.hash = parse_backend(value, backend::ghashes(), "GHASH");
        }
    }
    if (backends.ciphers.empty())
        backends.ciphers.push_back(Gcm(Key{}).cipher());
    if (backends.hash == Ghash::automatic && std::ranges::none_of(backend::ghashes(), [](Ghash g) {
            return accelerated(g) && backend::available(g);
        }))
        throw std::invalid_argument("no accelerated GHASH is available; select a --hash backend");
    return backends;
}

enum class Work { seal, open, reject, open_with_key_setup, seal_many, open_many };

const char* label(Work work) {
    switch (work) {
    case Work::seal:
        return "seal";
    case Work::open:
        return "open";
    case Work::reject:
        return "reject";
    case Work::open_with_key_setup:
        return "open_with_key_setup";
    case Work::seal_many:
        return "seal_many";
    case Work::open_many:
        return "open_many";
    }
    throw std::logic_error("unknown benchmark workload");
}

void require(bool good) {
    if (!good)
        throw std::runtime_error("benchmark AEAD operation failed");
}

#ifdef MKV_BENCH_OPENSSL
struct Aes {
    using Context = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    Context context{EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};
    const Aad aad;
    const bool opening;

    Aes(const Key& key, const Aad& associated, bool open) : aad(associated), opening(open) {
        require(bool(context));
        require(EVP_CipherInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, key.data(), nullptr,
                                  !opening) == 1);
    }

    void run(const Nonce& nonce, const Byte* in, Byte* out, std::size_t size, Tag& tag) {
        int length = 0;
        int written = 0;
        auto* ctx = context.get();
        require(EVP_CipherInit_ex(ctx, nullptr, nullptr, nullptr, nonce.data(), !opening) == 1);
        require(EVP_CipherUpdate(ctx, nullptr, &length, aad.data(), int(aad.size())) == 1);
        require(EVP_CipherUpdate(ctx, out, &written, in, int(size)) == 1);
        if (opening)
            require(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, int(tag.size()), tag.data()) ==
                    1);
        require(EVP_CipherFinal_ex(ctx, out + written, &length) == 1);
        require(std::size_t(written + length) == size);
        if (!opening)
            require(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, int(tag.size()), tag.data()) ==
                    1);
    }
};
#endif

struct Candidate {
    std::string label;
    Operation seal, run;
    std::vector<Byte> sealed;
    Nonce nonce{};
    Tag tag{};
    std::vector<double> trials;
    // Packets per call of run; timings are per packet.
    unsigned packets = 1;
};

volatile unsigned checksum = 0;

void increment(Nonce& nonce) {
    for (auto it = nonce.rbegin(); it != nonce.rend(); ++it)
        if (++*it != 0)
            break;
}

double measure(Candidate& candidate, Work work, const std::vector<Byte>& input,
               std::vector<Byte>& output, int milliseconds) {
    const auto deadline_interval = std::chrono::milliseconds(milliseconds);
    const bool sealing = work == Work::seal || work == Work::seal_many;
    const auto& source = sealing ? input : candidate.sealed;
    auto start = Clock::now();
    auto stop = start;
    std::size_t records = 0;
    do {
        // Amortize clock reads for short records, with at most 4 KiB per group.
        const auto group = std::max<std::size_t>(1, 4096 / input.size());
        for (std::size_t i = 0; i < group; ++i) {
            if (sealing)
                increment(candidate.nonce);
            candidate.run(candidate.nonce, source.data(), output.data(), input.size(),
                          candidate.tag);
        }
        records += group;
        stop = Clock::now();
    } while (stop - start < deadline_interval);
    checksum ^= output.front();
    return std::chrono::duration<double, std::nano>(stop - start).count() /
           double(records * candidate.packets);
}

Candidate mkv_candidate(const Key& key, Aad aad, Cipher cipher, Ghash hash, Work work) {
    const auto gcm = std::make_shared<Gcm>(*Gcm::create(key, cipher, hash));
    Operation seal = [gcm, aad](const Nonce& nonce, const Byte* in, Byte* out, std::size_t size,
                                Tag& tag) {
        const auto sealed = gcm->seal(nonce, {in, size}, {out, size}, aad);
        require(sealed.has_value());
        tag = *sealed;
    };
    Operation run = seal;
    if (work == Work::open_with_key_setup) {
        run = [key, cipher, hash, aad](const Nonce& nonce, const Byte* in, Byte* out,
                                       std::size_t size, Tag& tag) {
            const auto context = Gcm::create(key, cipher, hash);
            require(context->open(nonce, {in, size}, tag, {out, size}, aad));
        };
    } else if (work == Work::seal_many) {
        // Copies of the record with distinct nonces and outputs.
        const auto out = std::make_shared<std::vector<Byte>>();
        run = [gcm, aad, out](const Nonce& nonce, const Byte* in, Byte*, std::size_t size, Tag&) {
            out->resize(size * many_packets);
            std::array<Gcm::SealRequest, many_packets> requests;
            for (unsigned p = 0; p < many_packets; ++p) {
                auto packet_nonce = nonce;
                packet_nonce[0] ^= static_cast<Byte>(p);
                requests[p] = {packet_nonce, {in, size}, {out->data() + p * size, size}, aad};
            }
            require(gcm->seal_many(requests) == many_packets);
        };
    } else if (work == Work::open_many) {
        // Copies of the sealed record with distinct outputs.
        const auto out = std::make_shared<std::vector<Byte>>();
        run = [gcm, aad, out](const Nonce& nonce, const Byte* in, Byte*, std::size_t size,
                              Tag& tag) {
            out->resize(size * many_packets);
            std::array<Gcm::OpenRequest, many_packets> requests;
            for (unsigned p = 0; p < many_packets; ++p)
                requests[p] = {nonce, {in, size}, tag, {out->data() + p * size, size}, aad};
            require(gcm->open_many(requests) == many_packets);
        };
    } else if (work != Work::seal) {
        const bool expect_valid = work == Work::open;
        run = [gcm, aad, expect_valid](const Nonce& nonce, const Byte* in, Byte* out,
                                       std::size_t size, Tag& tag) {
            require(gcm->open(nonce, {in, size}, tag, {out, size}, aad) == expect_valid);
        };
    }
    Candidate candidate{
        std::string(backend::name(cipher)) + "+" + std::string(backend::name(hash)),
        std::move(seal),
        std::move(run),
        {},
        {},
        {},
        {}
    };
    if (work == Work::seal_many || work == Work::open_many)
        candidate.packets = many_packets;
    return candidate;
}

void run_case(std::size_t size, Work work, Aad aad, const PacketBackends* packet, unsigned rounds,
              int milliseconds, std::mt19937& random) {
    Key key{};
    // Synthetic keys, distinct across record sizes and operations.
    key[0] = static_cast<Byte>(work);
    for (unsigned i = 0; i < 4; ++i)
        key[1 + i] = static_cast<Byte>(size >> (8 * i));
    std::vector<Byte> input(size), output(size + 16);
    for (std::size_t i = 0; i < size; ++i)
        input[i] = static_cast<Byte>(7 + 13 * i);
    std::vector<Candidate> candidates;
    const auto selected_ciphers =
        packet ? std::span<const Cipher>(packet->ciphers) : backend::ciphers();
    for (auto cipher : selected_ciphers) {
        if (!backend::available(cipher))
            continue;
        for (auto hash : backend::ghashes()) {
            if (!backend::available(hash))
                continue;
            if (packet &&
                (packet->hash == Ghash::automatic ? !accelerated(hash) : hash != packet->hash))
                continue;
            candidates.push_back(mkv_candidate(key, aad, cipher, hash, work));
        }
    }
#ifdef MKV_BENCH_OPENSSL
    if (!packet) {
        const auto aes_seal = std::make_shared<Aes>(key, aad, false);
        const auto aes_run = work == Work::seal ? aes_seal : std::make_shared<Aes>(key, aad, true);
        candidates.push_back(
            {"openssl-aes-256-gcm",
             [aes_seal](const Nonce& nonce, const Byte* in, Byte* out, std::size_t n, Tag& tag) {
                 aes_seal->run(nonce, in, out, n, tag);
             },
             [aes_run](const Nonce& nonce, const Byte* in, Byte* out, std::size_t n, Tag& tag) {
                 aes_run->run(nonce, in, out, n, tag);
             },
             {},
             {},
             {},
             {}});
    }
#endif

    std::vector<std::size_t> order(candidates.size());
    std::iota(order.begin(), order.end(), 0);
    std::shuffle(order.begin(), order.end(), random);
    for (auto i : order) {
        auto& candidate = candidates[i];
        candidate.nonce[0] = static_cast<Byte>(i);
        candidate.sealed.resize(size + 16);
        candidate.seal(candidate.nonce, input.data(), candidate.sealed.data(), size, candidate.tag);
        if (work == Work::reject) {
            candidate.tag.back() ^= 1;
            std::fill(output.begin(), output.end(), 0xa5);
        }
        measure(candidate, work, input, output, 5);
        if (work == Work::reject)
            require(std::all_of(output.begin(), output.end(), [](Byte x) { return x == 0xa5; }));
        if (work == Work::open || work == Work::open_with_key_setup)
            require(std::equal(input.begin(), input.end(), output.begin()));
    }
    for (unsigned round = 0; round < rounds; ++round) {
        if (round % 2 == 0)
            std::shuffle(order.begin(), order.end(), random);
        else
            std::reverse(order.begin(), order.end());
        for (auto i : order)
            candidates[i].trials.push_back(
                measure(candidates[i], work, input, output, milliseconds));
    }

    for (auto& candidate : candidates) {
        const auto& trials = candidate.trials;
        auto sorted = trials;
        std::sort(sorted.begin(), sorted.end());
        const auto mid = sorted.size() / 2;
        const double median = sorted.size() % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
        std::cout << candidate.label << ',' << label(work) << ',' << size << ',' << median << ','
                  << size * 1e9 / (median * 1048576);
        for (double ns : trials)
            std::cout << ',' << ns;
        std::cout << '\n';
    }
}

} // namespace

int main(int argc, char** argv) try {
    int argument = 1;
    const bool packet = argc > argument && std::string_view(argv[argument]) == "--packet";
    const auto backends = packet ? parse_packet_backends(++argument, argc, argv) : PacketBackends{};
    if (argc > argument + 1)
        throw std::invalid_argument(usage);
    std::uint32_t seed = 0;
    if (argc > argument) {
        std::string input(argv[argument]);
        if (input.empty() || input.find_first_not_of("0123456789") != std::string::npos)
            throw std::invalid_argument("expected a decimal seed in 0..4294967295");
        auto parsed = std::stoull(input);
        if (parsed > UINT32_MAX)
            throw std::invalid_argument("seed exceeds 4294967295");
        seed = static_cast<std::uint32_t>(parsed);
    } else {
        seed = std::random_device{}();
    }
    constexpr unsigned rounds = 6;
    constexpr int milliseconds = 35;
    std::mt19937 random(seed);
    std::vector<std::pair<std::size_t, Work>> cases;
    if (packet) {
        for (auto work :
             {Work::seal, Work::open, Work::reject, Work::open_with_key_setup, Work::seal_many,
              Work::open_many})
            cases.emplace_back(backends.size, work);
    } else {
        for (auto size : {64u, 511u, 512u, 1024u, 1200u, 16384u, 262144u}) {
            cases.emplace_back(size, Work::seal);
            cases.emplace_back(size, Work::open);
        }
    }
    const std::array<Byte, 20> aad{};
    const auto associated = Aad(aad).first(packet ? 12 : aad.size());
    std::shuffle(cases.begin(), cases.end(), random);
#ifdef MKV_BENCH_OPENSSL
    std::cerr << OpenSSL_version(OPENSSL_VERSION) << ", ";
#else
    std::cerr << "Without OpenSSL, ";
#endif
    std::cerr << "AAD " << associated.size() << " bytes, seed " << seed << ", " << rounds
              << " trials of at least " << milliseconds << " ms\n";
    std::cout << std::fixed << std::setprecision(3);
    std::cout << "backend,operation,bytes,median_ns,mib_per_second";
    for (unsigned round = 1; round <= rounds; ++round)
        std::cout << ",trial_" << round << "_ns";
    std::cout << '\n';
    for (auto [size, work] : cases)
        run_case(size, work, associated, packet ? &backends : nullptr, rounds, milliseconds,
                 random);
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
