// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Microbenchmarks of single operations with nanobench: key setup, seal, open
// and rejection per packet size, seal_many and open_many per packet, GMAC,
// raw CTR and ECB over the same cipher per message size, and XTS per
// 512- and 4,096-byte sector and per request of consecutive sectors. On
// Linux, nanobench also reports cycles and instructions per operation where
// perf events are allowed. --json FILE writes the results for
// bench/compare_micro.py, which compares two builds.
#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>
#include <mkv/gmac.hpp>
#include <mkv/raw/ctr.hpp>
#include <mkv/raw/ecb.hpp>
#include <mkv/raw/xts.hpp>

#include <nanobench.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace mkv;
using backend::Cipher;
using backend::Ghash;
namespace nb = ankerl::nanobench;

constexpr auto usage = "usage: mkv_microbench [--cipher NAME] [--hash NAME] [--json FILE]\n";
constexpr std::size_t sizes[] = {16, 64, 256, 1400};
constexpr std::size_t many_sizes[] = {16, 64};
// XTS data units: the 512-byte and 4,096-byte sectors that disk encryption
// such as dm-crypt encrypts one unit at a time.
constexpr std::size_t sector_sizes[] = {512, 4096};

// Disk requests of consecutive sectors: a random 4 KiB access with 512-byte
// sectors, and a 128 KiB sequential access with 4,096-byte sectors.
struct Request {
    std::size_t sectors, sector_size;
};

constexpr Request requests[] = {{8, 512}, {32, 4096}};
constexpr unsigned many_packets = 64;

template <class Backend>
std::optional<Backend> find(std::string_view name, std::span<const Backend> list) {
    for (auto backend : list)
        if (backend::name(backend) == name && backend::available(backend))
            return backend;
    return std::nullopt;
}

// nanobench drops its results when the unit changes, so they are kept here
// for --json first.
std::vector<nb::Result> earlier_results;

nb::Bench& use_unit(nb::Bench& bench, const char* unit, std::size_t batch) {
    if (bench.unit() != unit) {
        const auto& results = bench.results();
        earlier_results.insert(earlier_results.end(), results.begin(), results.end());
    }
    return bench.unit(unit).batch(batch);
}

std::string label(std::string_view operation, std::size_t size) {
    return std::string(operation) + " " + std::to_string(size) + " B";
}

void run_single(nb::Bench& bench, const Gcm& gcm, std::size_t size) {
    std::vector<Byte> input(size, 7), sealed(size), output(size);
    const std::array<Byte, 12> aad{};
    Gcm::Nonce nonce{};
    std::uint32_t count = 0;
    use_unit(bench, "packet", 1);
    bench.run(label("seal", size), [&] {
        std::copy_n(reinterpret_cast<const Byte*>(&++count), 4, nonce.data());
        nb::doNotOptimizeAway(gcm.seal(nonce, input, output, aad));
    });
    const auto tag = *gcm.seal(nonce, input, sealed, aad);
    auto forged = tag;
    forged[0] ^= 1;
    bench.run(label("open", size),
              [&] { nb::doNotOptimizeAway(gcm.open(nonce, sealed, tag, output, aad)); });
    bench.run(label("reject", size),
              [&] { nb::doNotOptimizeAway(gcm.open(nonce, sealed, forged, output, aad)); });
}

// Copies of one packet with distinct nonces and outputs.
void run_many(nb::Bench& bench, const Gcm& gcm, std::size_t size) {
    std::vector<Byte> input(size, 7), output(size * many_packets);
    const std::array<Byte, 12> aad{};
    std::array<Gcm::SealRequest, many_packets> seals;
    std::array<Gcm::OpenRequest, many_packets> opens;
    std::vector<Byte> sealed(size * many_packets);
    for (unsigned p = 0; p < many_packets; ++p) {
        Gcm::Nonce nonce{};
        nonce[0] = static_cast<Byte>(p);
        const auto sealed_part = std::span(sealed).subspan(p * size, size);
        const auto tag = *gcm.seal(nonce, input, sealed_part, aad);
        seals[p] = {nonce, input, std::span(output).subspan(p * size, size), aad};
        opens[p] = {nonce, sealed_part, tag, std::span(output).subspan(p * size, size), aad};
    }
    use_unit(bench, "packet", many_packets);
    bench.run(label("seal_many", size), [&] { nb::doNotOptimizeAway(gcm.seal_many(seals)); });
    bench.run(label("open_many", size), [&] { nb::doNotOptimizeAway(gcm.open_many(opens)); });
}

// GMAC, raw CTR and ECB of the message, with the cipher and GHASH of gcm.
void run_other_modes(nb::Bench& bench, const Key256& key, const Gcm& gcm, std::size_t size) {
    std::vector<Byte> input(size, 7), output(size);
    const auto gmac = *Gmac::create(key, gcm.cipher(), gcm.ghash());
    const auto ctr = *raw::Ctr::create(key, gcm.cipher());
    const auto ecb = *raw::Ecb::create(key, gcm.cipher());
    Gmac::Nonce nonce{};
    std::uint32_t count = 0;
    use_unit(bench, "message", 1);
    bench.run(label("gmac", size), [&] {
        std::copy_n(reinterpret_cast<const Byte*>(&++count), 4, nonce.data());
        nb::doNotOptimizeAway(gmac.compute(nonce, input));
    });
    bench.run(label("ctr", size), [&] {
        std::copy_n(reinterpret_cast<const Byte*>(&++count), 4, nonce.data());
        nb::doNotOptimizeAway(ctr.apply_keystream(nonce, 1, input, output));
    });
    // ECB of the whole blocks.
    const auto blocks = std::span(input).first(size / 16 * 16);
    const auto out = std::span(output).first(blocks.size());
    bench.run(label("ecb encrypt", size), [&] { nb::doNotOptimizeAway(ecb.encrypt(blocks, out)); });
    bench.run(label("ecb decrypt", size), [&] { nb::doNotOptimizeAway(ecb.decrypt(blocks, out)); });
}

// XTS of one sector, numbered like consecutive sectors of a disk.
void run_xts(nb::Bench& bench, const Gcm& gcm, std::size_t size) {
    std::vector<Byte> input(size, 7), output(size);
    raw::Xts::Key512 key;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i + 1);
    const auto xts = *raw::Xts::create(key, gcm.cipher());
    std::uint64_t sector = 0;
    use_unit(bench, "sector", 1);
    bench.run(label("xts encrypt", size), [&] {
        nb::doNotOptimizeAway(xts.encrypt(raw::Xts::data_unit_tweak(++sector), input, output));
    });
    bench.run(label("xts decrypt", size), [&] {
        nb::doNotOptimizeAway(xts.decrypt(raw::Xts::data_unit_tweak(++sector), input, output));
    });
}

// A request of consecutive sectors, one call per sector and one call for
// all of them.
void run_xts_request(nb::Bench& bench, const Gcm& gcm, Request request) {
    const auto size = request.sectors * request.sector_size;
    std::vector<Byte> input(size, 7), output(size);
    raw::Xts::Key512 key;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i + 1);
    const auto xts = *raw::Xts::create(key, gcm.cipher());
    const auto name = [&](const char* operation) {
        return std::string(operation) + " " + std::to_string(request.sectors) + "x" +
               std::to_string(request.sector_size) + " B";
    };
    std::uint64_t first = 0;
    use_unit(bench, "request", 1);
    for (bool decrypt : {false, true})
        bench.run(name(decrypt ? "xts decrypt" : "xts encrypt"), [&] {
            first += request.sectors;
            for (std::size_t s = 0; s < request.sectors; ++s) {
                const auto at = s * request.sector_size;
                const auto from = std::span(input).subspan(at, request.sector_size);
                const auto to = std::span(output).subspan(at, request.sector_size);
                const auto tweak = raw::Xts::data_unit_tweak(first + s);
                nb::doNotOptimizeAway(decrypt ? xts.decrypt(tweak, from, to)
                                              : xts.encrypt(tweak, from, to));
            }
        });
    // The same request in one call.
    for (bool decrypt : {false, true})
        bench.run(name(decrypt ? "xts decrypt_units" : "xts encrypt_units"), [&] {
            first += request.sectors;
            nb::doNotOptimizeAway(
                decrypt ? xts.decrypt_units(first, request.sector_size, input, output)
                        : xts.encrypt_units(first, request.sector_size, input, output));
        });
}

} // namespace

int main(int argc, char** argv) {
    auto cipher = Cipher::automatic;
    auto ghash = Ghash::automatic;
    const char* json = nullptr;
    for (int i = 1; i < argc; i += 2) {
        const std::string_view option(argv[i]);
        if (i + 1 >= argc) {
            std::fputs(usage, stderr);
            return 2;
        }
        const std::string_view value(argv[i + 1]);
        if (option == "--cipher") {
            const auto found = find(value, backend::ciphers());
            if (!found) {
                std::fprintf(stderr, "cipher unavailable: %s\n", argv[i + 1]);
                return 2;
            }
            cipher = *found;
        } else if (option == "--hash") {
            const auto found = find(value, backend::ghashes());
            if (!found) {
                std::fprintf(stderr, "GHASH unavailable: %s\n", argv[i + 1]);
                return 2;
            }
            ghash = *found;
        } else if (option == "--json") {
            json = argv[i + 1];
        } else {
            std::fputs(usage, stderr);
            return 2;
        }
    }
    Key256 key{};
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    const auto gcm = *Gcm::create(key, cipher, ghash);
    const std::string title =
        std::string(backend::name(gcm.cipher())) + "+" + std::string(backend::name(gcm.ghash()));

    nb::Bench bench;
    bench.title(title).performanceCounters(true);
    use_unit(bench, "key", 1).run("key setup", [&] {
        nb::doNotOptimizeAway(Gcm::create(key, gcm.cipher(), gcm.ghash()));
    });
    for (auto size : sizes)
        run_single(bench, gcm, size);
    for (auto size : many_sizes)
        run_many(bench, gcm, size);
    for (auto size : sizes)
        run_other_modes(bench, key, gcm, size);
    for (auto size : sector_sizes)
        run_xts(bench, gcm, size);
    for (auto request : requests)
        run_xts_request(bench, gcm, request);
    if (json) {
        auto results = earlier_results;
        results.insert(results.end(), bench.results().begin(), bench.results().end());
        std::ofstream out(json);
        nb::render(nb::templates::json(), results, out);
    }
    return 0;
}
