// collect_entropy.cc — Project-specific entropy collector.
//
// Unlike `openssl rand`, this tool sources bytes through the EXACT
// function the V2X simulation uses in production:
//   CryptoEngine::randomBytes(size_t n)
//     → RAND_bytes (OpenSSL 3.x EVP)
//       → /dev/urandom (Linux CSPRNG: RDSEED + interrupt timing + jitter)
//
// Output binary is consumed by the NIST SP 800-90B EntropyAssessment
// and SP 800-22 STS tools.  Because the collector links against the
// same CryptoEngine translation unit that drives ECDSA nonce
// generation, AES-GCM IV derivation, X25519/ML-KEM-768 keygen, and
// WitnessReport nonces, the measured entropy rate is provably the
// entropy the simulation actually consumes — not a generic OpenSSL
// sample.
//
// Usage:
//   ./bin/ioav_entropy <output_file> <size_bytes> [chunk_bytes]
// Example:
//   ./bin/ioav_entropy entropy_assessment/project_10mb.bin 10485760
//
// The chunk argument (default 4096 B) controls the loop granularity —
// each iteration calls randomBytes(chunk) to exercise the
// OpenSSL RAND_bytes code path repeatedly, matching the per-operation
// pattern of the simulation (a fresh randomBytes() call per ECDSA
// signature, per ML-KEM-768 encapsulation, per witness nonce, etc.).

#include "../crypto/CryptoEngine.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>

static void usage(const char* argv0)
{
    std::cerr << "Usage: " << argv0
              << " <output_file> <size_bytes> [chunk_bytes]\n"
              << "\n"
              << "Collects <size_bytes> of entropy by repeatedly calling\n"
              << "CryptoEngine::randomBytes(chunk), writing the concatenated\n"
              << "output to <output_file>.  Default chunk = 4096.\n"
              << "\n"
              << "Typical sizes:\n"
              << "  1048576    (1 MiB — SP 800-90B minimum, noisy estimators)\n"
              << "  10485760   (10 MiB — stable SP 800-90B estimators)\n"
              << "  125000000  (125 MB = 1 Gbit — SP 800-22 100-stream run)\n";
}

int main(int argc, char** argv)
{
    if (argc < 3 || argc > 4) { usage(argv[0]); return 1; }

    const std::string outPath = argv[1];
    char* end = nullptr;
    const long long sizeBytesLL = std::strtoll(argv[2], &end, 10);
    if (!end || *end != '\0' || sizeBytesLL <= 0) {
        std::cerr << "error: invalid size '" << argv[2] << "'\n";
        return 1;
    }
    const size_t sizeBytes = static_cast<size_t>(sizeBytesLL);

    size_t chunk = 4096;
    if (argc == 4) {
        const long long chunkLL = std::strtoll(argv[3], &end, 10);
        if (!end || *end != '\0' || chunkLL <= 0 || chunkLL > (1 << 20)) {
            std::cerr << "error: invalid chunk '" << argv[3]
                      << "' (must be 1..1048576)\n";
            return 1;
        }
        chunk = static_cast<size_t>(chunkLL);
    }

    std::ofstream out(outPath, std::ios::binary);
    if (!out) {
        std::cerr << "error: cannot open '" << outPath << "' for writing\n";
        return 1;
    }

    std::cerr << "Source:        CryptoEngine::randomBytes (production path)\n"
              << "Backend:       OpenSSL RAND_bytes -> /dev/urandom\n"
              << "Target size:   " << sizeBytes << " bytes ("
              << (sizeBytes * 8ULL) << " bits)\n"
              << "Chunk size:    " << chunk << " bytes\n"
              << "Iterations:    " << ((sizeBytes + chunk - 1) / chunk) << "\n"
              << "Output:        " << outPath << "\n";

    const auto t0 = std::chrono::steady_clock::now();

    size_t written = 0;
    size_t iters   = 0;
    while (written < sizeBytes) {
        const size_t want = std::min(chunk, sizeBytes - written);
        auto buf = CryptoEngine::randomBytes(want);
        if (buf.size() != want) {
            std::cerr << "error: randomBytes returned "
                      << buf.size() << " of " << want
                      << " bytes (iteration " << iters << ")\n";
            return 2;
        }
        out.write(reinterpret_cast<const char*>(buf.data()),
                  static_cast<std::streamsize>(buf.size()));
        if (!out) {
            std::cerr << "error: write failed at byte " << written << "\n";
            return 3;
        }
        written += buf.size();
        iters++;
        if (iters % 1000 == 0) {
            const double pct = 100.0 * static_cast<double>(written)
                             / static_cast<double>(sizeBytes);
            std::cerr << "  " << written << " / " << sizeBytes
                      << " bytes (" << pct << " %)\r" << std::flush;
        }
    }
    out.close();

    const auto dt = std::chrono::duration<double>(
                        std::chrono::steady_clock::now() - t0).count();

    std::cerr << "\nCollected " << written << " bytes in "
              << iters << " randomBytes() calls over "
              << dt << " s ("
              << (static_cast<double>(written) / (1024.0 * 1024.0 * dt))
              << " MB/s)\n";

    return 0;
}
