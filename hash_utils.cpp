/*
 * hash_utils.cpp
 * ──────────────
 * Pure C++ implementations of MD5, SHA-1, and SHA-256.
 *
 * References:
 *   MD5    – RFC 1321 (Rivest, 1992)
 *   SHA-1  – FIPS 180-4
 *   SHA-256– FIPS 180-4
 */

#include "hash_utils.h"
#include <sstream>
#include <iomanip>
#include <cstring>
#include <vector>

// ═══════════════════════════════════════════════════════════
//  Utility helpers
// ═══════════════════════════════════════════════════════════

namespace {

// Rotate-left 32-bit
inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32 - n));
}
// Rotate-right 32-bit
inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

// Store uint32 in little-endian order (MD5)
inline void storeLe32(uint8_t* out, uint32_t v) {
    out[0] = (uint8_t)(v);
    out[1] = (uint8_t)(v >> 8);
    out[2] = (uint8_t)(v >> 16);
    out[3] = (uint8_t)(v >> 24);
}

// Store uint32 in big-endian order (SHA-1, SHA-256)
inline void storeBe32(uint8_t* out, uint32_t v) {
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)(v);
}

// Store uint64 in big-endian order
inline void storeBe64(uint8_t* out, uint64_t v) {
    for (int i = 7; i >= 0; --i) { out[i] = (uint8_t)(v & 0xFF); v >>= 8; }
}

// Read uint32 big-endian
inline uint32_t readBe32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
}

} // anonymous namespace


// ═══════════════════════════════════════════════════════════
//  MD5
// ═══════════════════════════════════════════════════════════
namespace {

// Per-round shift amounts
const uint32_t MD5_S[64] = {
    7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
    5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
    4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
    6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
};

// Pre-computed table: K[i] = floor(2^32 * |sin(i+1)|)
const uint32_t MD5_K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,
    0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,
    0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,
    0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,
    0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,
    0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,
    0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,
    0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,
    0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
};

std::string computeMD5(const std::string& msg) {
    // Initial hash state (little-endian)
    uint32_t a0 = 0x67452301, b0 = 0xefcdab89,
             c0 = 0x98badcfe, d0 = 0x10325476;

    // Pre-processing: pad message
    std::vector<uint8_t> data(msg.begin(), msg.end());
    uint64_t origBitLen = (uint64_t)data.size() * 8;
    data.push_back(0x80);
    while (data.size() % 64 != 56)
        data.push_back(0x00);
    // Append length in little-endian
    for (int i = 0; i < 8; ++i)
        data.push_back((uint8_t)(origBitLen >> (8 * i)));

    // Process each 512-bit chunk
    for (size_t offset = 0; offset < data.size(); offset += 64) {
        uint32_t M[16];
        for (int i = 0; i < 16; ++i) {
            M[i] = (uint32_t)data[offset + i*4]
                 | ((uint32_t)data[offset + i*4+1] << 8)
                 | ((uint32_t)data[offset + i*4+2] << 16)
                 | ((uint32_t)data[offset + i*4+3] << 24);
        }

        uint32_t A = a0, B = b0, C = c0, D = d0;

        for (int i = 0; i < 64; ++i) {
            uint32_t F, g;
            if (i < 16) {
                F = (B & C) | (~B & D); g = i;
            } else if (i < 32) {
                F = (D & B) | (~D & C); g = (5*i + 1) % 16;
            } else if (i < 48) {
                F = B ^ C ^ D;          g = (3*i + 5) % 16;
            } else {
                F = C ^ (B | ~D);       g = (7*i) % 16;
            }
            F = F + A + MD5_K[i] + M[g];
            A = D; D = C; C = B;
            B = B + rotl32(F, MD5_S[i]);
        }

        a0 += A; b0 += B; c0 += C; d0 += D;
    }

    uint8_t digest[16];
    storeLe32(digest + 0,  a0);
    storeLe32(digest + 4,  b0);
    storeLe32(digest + 8,  c0);
    storeLe32(digest + 12, d0);
    return HashUtils::toHex(digest, 16);
}

} // anonymous namespace


// ═══════════════════════════════════════════════════════════
//  SHA-1
// ═══════════════════════════════════════════════════════════
namespace {

std::string computeSHA1(const std::string& msg) {
    uint32_t h0 = 0x67452301, h1 = 0xEFCDAB89,
             h2 = 0x98BADCFE, h3 = 0x10325476,
             h4 = 0xC3D2E1F0;

    std::vector<uint8_t> data(msg.begin(), msg.end());
    uint64_t origBitLen = (uint64_t)data.size() * 8;
    data.push_back(0x80);
    while (data.size() % 64 != 56)
        data.push_back(0x00);
    uint8_t lenBytes[8];
    storeBe64(lenBytes, origBitLen);
    for (int i = 0; i < 8; ++i) data.push_back(lenBytes[i]);

    for (size_t offset = 0; offset < data.size(); offset += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i)
            w[i] = readBe32(data.data() + offset + i*4);
        for (int i = 16; i < 80; ++i)
            w[i] = rotl32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);

        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;

        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20) {
                f = (b & c) | (~b & d); k = 0x5A827999;
            } else if (i < 40) {
                f = b ^ c ^ d;          k = 0x6ED9EBA1;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC;
            } else {
                f = b ^ c ^ d;          k = 0xCA62C1D6;
            }
            uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
        }

        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }

    uint8_t digest[20];
    storeBe32(digest +  0, h0); storeBe32(digest +  4, h1);
    storeBe32(digest +  8, h2); storeBe32(digest + 12, h3);
    storeBe32(digest + 16, h4);
    return HashUtils::toHex(digest, 20);
}

} // anonymous namespace


// ═══════════════════════════════════════════════════════════
//  SHA-256
// ═══════════════════════════════════════════════════════════
namespace {

const uint32_t SHA256_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

std::string computeSHA256(const std::string& msg) {
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    std::vector<uint8_t> data(msg.begin(), msg.end());
    uint64_t origBitLen = (uint64_t)data.size() * 8;
    data.push_back(0x80);
    while (data.size() % 64 != 56)
        data.push_back(0x00);
    uint8_t lenBytes[8];
    storeBe64(lenBytes, origBitLen);
    for (int i = 0; i < 8; ++i) data.push_back(lenBytes[i]);

    for (size_t offset = 0; offset < data.size(); offset += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = readBe32(data.data() + offset + i*4);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i-15],7)^rotr32(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1 = rotr32(w[i-2],17)^rotr32(w[i-2],19) ^(w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }

        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],
                 e=h[4],f=h[5],g=h[6],hh=h[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1    = rotr32(e,6)^rotr32(e,11)^rotr32(e,25);
            uint32_t ch    = (e & f) ^ (~e & g);
            uint32_t temp1 = hh + S1 + ch + SHA256_K[i] + w[i];
            uint32_t S0    = rotr32(a,2)^rotr32(a,13)^rotr32(a,22);
            uint32_t maj   = (a & b)^(a & c)^(b & c);
            uint32_t temp2 = S0 + maj;

            hh=g; g=f; f=e; e=d+temp1;
            d=c; c=b; b=a; a=temp1+temp2;
        }

        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
        h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

    uint8_t digest[32];
    for (int i = 0; i < 8; ++i) storeBe32(digest + i*4, h[i]);
    return HashUtils::toHex(digest, 32);
}

} // anonymous namespace


// ═══════════════════════════════════════════════════════════
//  Public API
// ═══════════════════════════════════════════════════════════

namespace HashUtils {

std::string toHex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i)
        oss << std::setw(2) << (int)data[i];
    return oss.str();
}

std::string md5   (const std::string& input) { return computeMD5(input);    }
std::string sha1  (const std::string& input) { return computeSHA1(input);   }
std::string sha256(const std::string& input) { return computeSHA256(input); }

std::string hash(const std::string& input, const std::string& algo) {
    if (algo == "MD5")    return md5(input);
    if (algo == "SHA1")   return sha1(input);
    if (algo == "SHA256") return sha256(input);
    return "";
}

} // namespace HashUtils
