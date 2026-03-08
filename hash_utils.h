#pragma once
#include <string>
#include <cstdint>

// ─────────────────────────────────────────────
//  HashUtils – pure-C++ implementations of
//  MD5, SHA-1, and SHA-256 (no external libs)
// ─────────────────────────────────────────────
namespace HashUtils {

    std::string md5   (const std::string& input);
    std::string sha1  (const std::string& input);
    std::string sha256(const std::string& input);

    // Convenience: hash with a chosen algorithm name
    // algorithm ∈ { "MD5", "SHA1", "SHA256" }
    std::string hash(const std::string& input,
                     const std::string& algorithm);

    // Pretty-print a hex digest
    std::string toHex(const uint8_t* data, size_t len);
}
