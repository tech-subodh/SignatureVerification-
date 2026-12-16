#include <jni.h>
#include <signal.h>
#include <unistd.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace {

[[noreturn]] void terminate_app() {
    kill(getpid(), SIGKILL);
    _exit(1);
}

// -----------------------------------------------------------------------------
// Compile-time XOR obfuscation helpers (prevent plaintext strings/hashes in .so)
// -----------------------------------------------------------------------------

template <size_t N, uint8_t Seed>
class ObfuscatedBytes {
public:
    constexpr ObfuscatedBytes(const std::array<uint8_t, N>& raw) : encoded_{} {
        for (size_t i = 0; i < N; ++i) {
            encoded_[i] = static_cast<uint8_t>(raw[i] ^ mask(i));
        }
    }

    bool matches_constant_time(const uint8_t* actual) const {
        if (actual == nullptr) {
            return false;
        }
        const volatile uint8_t* ptr = encoded_;
        volatile uint8_t diff = 0;
        for (size_t i = 0; i < N; ++i) {
            const uint8_t expected = static_cast<uint8_t>(ptr[i] ^ mask(i));
            diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(actual[i] ^ expected));
        }
        return diff == 0;
    }

private:
    static constexpr uint8_t mask(size_t i) {
        return static_cast<uint8_t>((((Seed + static_cast<uint8_t>(i * 0x4Du)) ^ 0xA5u) +
                                     static_cast<uint8_t>(i * 0x13u)) &
                                    0xFFu);
    }

    uint8_t encoded_[N];
};

template <size_t N, uint8_t Seed>
class ObfString {
public:
    constexpr ObfString(const char (&literal)[N]) : encoded_{} {
        for (size_t i = 0; i < N; ++i) {
            encoded_[i] = static_cast<uint8_t>(static_cast<uint8_t>(literal[i]) ^ mask(i));
        }
    }

    std::string decode() const {
        const volatile uint8_t* ptr = encoded_;
        std::string out(N - 1, '\0');
        for (size_t i = 0; i < N - 1; ++i) {
            out[i] = static_cast<char>(static_cast<uint8_t>(ptr[i] ^ mask(i)));
        }
        return out;
    }

private:
    static constexpr uint8_t mask(size_t i) {
        return static_cast<uint8_t>((((Seed ^ static_cast<uint8_t>(i * 0x5Au)) + 0x29u) ^
                                     static_cast<uint8_t>(i * 0x17u)) &
                                    0xFFu);
    }

    uint8_t encoded_[N];
};

template <uint8_t Seed, size_t N>
constexpr ObfString<N, Seed> make_obf_str(const char (&literal)[N]) {
    return ObfString<N, Seed>(literal);
}

// Expected keystore certificate hashes (compile-time XOR obfuscated)
// SHA-1:   A3:43:50:F4:B3:68:F3:82:5A:D0:F8:FF:D7:7E:55:B5:E7:C5:29:71
// SHA-256: 7F:D1:80:33:5F:97:5A:2B:8A:08:0B:FA:9E:23:D9:74:1C:D8:A8:8D:99:3E:C0:D0:3E:1C:53:F4:CA:D9:39:AB
// MD5:     E4:6D:8B:45:DC:EF:EC:40:B0:62:7B:29:05:0D:9D:12

static constexpr ObfuscatedBytes<20, 0x3Cu> kExpectedSha1({
    0xA3, 0x43, 0x50, 0xF4, 0xB3, 0x68, 0xF3, 0x82, 0x5A, 0xD0,
    0xF8, 0xFF, 0xD7, 0x7E, 0x55, 0xB5, 0xE7, 0xC5, 0x29, 0x71
});

static constexpr ObfuscatedBytes<32, 0x7Au> kExpectedSha256({
    0x7F, 0xD1, 0x80, 0x33, 0x5F, 0x97, 0x5A, 0x2B,
    0x8A, 0x08, 0x0B, 0xFA, 0x9E, 0x23, 0xD9, 0x74,
    0x1C, 0xD8, 0xA8, 0x8D, 0x99, 0x3E, 0xC0, 0xD0,
    0x3E, 0x1C, 0x53, 0xF4, 0xCA, 0xD9, 0x39, 0xAB
});

static constexpr ObfuscatedBytes<16, 0xE1u> kExpectedMd5({
    0xE4, 0x6D, 0x8B, 0x45, 0xDC, 0xEF, 0xEC, 0x40,
    0xB0, 0x62, 0x7B, 0x29, 0x05, 0x0D, 0x9D, 0x12
});

// -----------------------------------------------------------------------------
// Architecture-independent, alignment-safe endianness & bit rotation helpers
// -----------------------------------------------------------------------------

inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

inline uint32_t load_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void store_be32(uint32_t v, uint8_t* p) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}

inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint32_t v, uint8_t* p) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
}

// -----------------------------------------------------------------------------
// Pure C++ MD5 (RFC 1321) - 32-bit/64-bit architecture independent
// -----------------------------------------------------------------------------

std::array<uint8_t, 16> compute_md5(const uint8_t* data, size_t len) {
    static constexpr uint32_t kShifts[64] = {
        7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
        5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
        4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
        6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
    };

    static constexpr uint32_t kTable[64] = {
        0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU,
        0xf57c0fafU, 0x4787c62aU, 0xa8304613U, 0xfd469501U,
        0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU,
        0x6b901122U, 0xfd987193U, 0xa679438eU, 0x49b40821U,
        0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU,
        0xd62f105dU, 0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U,
        0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU,
        0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU,
        0xfffa3942U, 0x8771f681U, 0x6d9d6122U, 0xfde5380cU,
        0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U,
        0x289b7ec6U, 0xeaa127faU, 0xd4ef3085U, 0x04881d05U,
        0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U,
        0xf4292244U, 0x432aff97U, 0xab9423a7U, 0xfc93a039U,
        0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
        0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U,
        0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU, 0xeb86d391U
    };

    uint32_t h0 = 0x67452301U;
    uint32_t h1 = 0xefcdab89U;
    uint32_t h2 = 0x98badcfeU;
    uint32_t h3 = 0x10325476U;

    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    const size_t rem = len % 64U;
    const size_t pad_zeros = (rem < 56U) ? (55U - rem) : (119U - rem);
    const size_t total_len = len + 1U + pad_zeros + 8U;

    std::vector<uint8_t> msg;
    msg.reserve(total_len);
    if (data != nullptr && len > 0U) {
        msg.insert(msg.end(), data, data + len);
    }
    msg.push_back(0x80U);
    msg.resize(total_len, 0U);

    for (size_t i = 0; i < 8U; ++i) {
        msg[total_len - 8U + i] = static_cast<uint8_t>((bit_len >> (i * 8U)) & 0xFFULL);
    }

    for (size_t offset = 0; offset < total_len; offset += 64U) {
        uint32_t m[16];
        for (size_t i = 0; i < 16U; ++i) {
            m[i] = load_le32(&msg[offset + i * 4U]);
        }

        uint32_t a = h0;
        uint32_t b = h1;
        uint32_t c = h2;
        uint32_t d = h3;

        for (uint32_t i = 0; i < 64U; ++i) {
            uint32_t f = 0;
            uint32_t g = 0;
            if (i < 16U) {
                f = (b & c) | ((~b) & d);
                g = i;
            } else if (i < 32U) {
                f = (d & b) | ((~d) & c);
                g = (5U * i + 1U) % 16U;
            } else if (i < 48U) {
                f = b ^ c ^ d;
                g = (3U * i + 5U) % 16U;
            } else {
                f = c ^ (b | (~d));
                g = (7U * i) % 16U;
            }

            const uint32_t temp = d;
            d = c;
            c = b;
            b = b + rotl32(a + f + kTable[i] + m[g], kShifts[i]);
            a = temp;
        }

        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
    }

    std::array<uint8_t, 16> digest{};
    store_le32(h0, &digest[0]);
    store_le32(h1, &digest[4]);
    store_le32(h2, &digest[8]);
    store_le32(h3, &digest[12]);
    return digest;
}

// -----------------------------------------------------------------------------
// Pure C++ SHA-1 (FIPS 180-4) - 32-bit/64-bit architecture independent
// -----------------------------------------------------------------------------

std::array<uint8_t, 20> compute_sha1(const uint8_t* data, size_t len) {
    uint32_t h0 = 0x67452301U;
    uint32_t h1 = 0xEFCDAB89U;
    uint32_t h2 = 0x98BADCFEU;
    uint32_t h3 = 0x10325476U;
    uint32_t h4 = 0xC3D2E1F0U;

    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    const size_t rem = len % 64U;
    const size_t pad_zeros = (rem < 56U) ? (55U - rem) : (119U - rem);
    const size_t total_len = len + 1U + pad_zeros + 8U;

    std::vector<uint8_t> msg;
    msg.reserve(total_len);
    if (data != nullptr && len > 0U) {
        msg.insert(msg.end(), data, data + len);
    }
    msg.push_back(0x80U);
    msg.resize(total_len, 0U);

    for (size_t i = 0; i < 8U; ++i) {
        msg[total_len - 8U + i] = static_cast<uint8_t>((bit_len >> ((7U - i) * 8U)) & 0xFFULL);
    }

    for (size_t offset = 0; offset < total_len; offset += 64U) {
        uint32_t w[80];
        for (size_t i = 0; i < 16U; ++i) {
            w[i] = load_be32(&msg[offset + i * 4U]);
        }
        for (size_t i = 16U; i < 80U; ++i) {
            w[i] = rotl32(w[i - 3U] ^ w[i - 8U] ^ w[i - 14U] ^ w[i - 16U], 1U);
        }

        uint32_t a = h0;
        uint32_t b = h1;
        uint32_t c = h2;
        uint32_t d = h3;
        uint32_t e = h4;

        for (size_t i = 0; i < 80U; ++i) {
            uint32_t f = 0;
            uint32_t k = 0;
            if (i < 20U) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999U;
            } else if (i < 40U) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1U;
            } else if (i < 60U) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCU;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6U;
            }

            const uint32_t temp = rotl32(a, 5U) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl32(b, 30U);
            b = a;
            a = temp;
        }

        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
        h4 += e;
    }

    std::array<uint8_t, 20> digest{};
    store_be32(h0, &digest[0]);
    store_be32(h1, &digest[4]);
    store_be32(h2, &digest[8]);
    store_be32(h3, &digest[12]);
    store_be32(h4, &digest[16]);
    return digest;
}

// -----------------------------------------------------------------------------
// Pure C++ SHA-256 (FIPS 180-4) - 32-bit/64-bit architecture independent
// -----------------------------------------------------------------------------

std::array<uint8_t, 32> compute_sha256(const uint8_t* data, size_t len) {
    static constexpr uint32_t kRoundConstants[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };

    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    const size_t rem = len % 64U;
    const size_t pad_zeros = (rem < 56U) ? (55U - rem) : (119U - rem);
    const size_t total_len = len + 1U + pad_zeros + 8U;

    std::vector<uint8_t> msg;
    msg.reserve(total_len);
    if (data != nullptr && len > 0U) {
        msg.insert(msg.end(), data, data + len);
    }
    msg.push_back(0x80U);
    msg.resize(total_len, 0U);

    for (size_t i = 0; i < 8U; ++i) {
        msg[total_len - 8U + i] = static_cast<uint8_t>((bit_len >> ((7U - i) * 8U)) & 0xFFULL);
    }

    for (size_t offset = 0; offset < total_len; offset += 64U) {
        uint32_t w[64];
        for (size_t i = 0; i < 16U; ++i) {
            w[i] = load_be32(&msg[offset + i * 4U]);
        }
        for (size_t i = 16U; i < 64U; ++i) {
            const uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
            const uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }

        uint32_t a = h[0];
        uint32_t b = h[1];
        uint32_t c = h[2];
        uint32_t d = h[3];
        uint32_t e = h[4];
        uint32_t f = h[5];
        uint32_t g = h[6];
        uint32_t hh = h[7];

        for (size_t i = 0; i < 64U; ++i) {
            const uint32_t s1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + s1 + ch + kRoundConstants[i] + w[i];
            const uint32_t s0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }

    std::array<uint8_t, 32> digest{};
    for (size_t i = 0; i < 8U; ++i) {
        store_be32(h[i], &digest[i * 4U]);
    }
    return digest;
}

// -----------------------------------------------------------------------------
// JNI helpers & triple-hash signature verification
// -----------------------------------------------------------------------------

bool clear_if_exception(JNIEnv* env) {
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return true;
    }
    return false;
}

bool verify_certificate_bytes(const uint8_t* cert_data, size_t cert_len) {
    if (cert_data == nullptr || cert_len == 0) {
        return false;
    }

    const std::array<uint8_t, 20> sha1_digest = compute_sha1(cert_data, cert_len);
    const std::array<uint8_t, 32> sha256_digest = compute_sha256(cert_data, cert_len);
    const std::array<uint8_t, 16> md5_digest = compute_md5(cert_data, cert_len);

    const bool sha1_ok = kExpectedSha1.matches_constant_time(sha1_digest.data());
    const bool sha256_ok = kExpectedSha256.matches_constant_time(sha256_digest.data());
    const bool md5_ok = kExpectedMd5.matches_constant_time(md5_digest.data());

    return sha1_ok && sha256_ok && md5_ok;
}

bool verify_signature_object(JNIEnv* env, jobject signature_obj, jmethodID to_byte_array_mid) {
    if (signature_obj == nullptr || to_byte_array_mid == nullptr) {
        return false;
    }

    jbyteArray cert_bytes = static_cast<jbyteArray>(
        env->CallObjectMethod(signature_obj, to_byte_array_mid));
    if (clear_if_exception(env) || cert_bytes == nullptr) {
        if (cert_bytes != nullptr) {
            env->DeleteLocalRef(cert_bytes);
        }
        return false;
    }

    const jsize len = env->GetArrayLength(cert_bytes);
    if (clear_if_exception(env) || len <= 0) {
        env->DeleteLocalRef(cert_bytes);
        return false;
    }

    std::vector<uint8_t> raw_cert(static_cast<size_t>(len));
    env->GetByteArrayRegion(cert_bytes, 0, len, reinterpret_cast<jbyte*>(raw_cert.data()));
    const bool has_exc = clear_if_exception(env);
    env->DeleteLocalRef(cert_bytes);

    if (has_exc) {
        return false;
    }

    return verify_certificate_bytes(raw_cert.data(), raw_cert.size());
}

bool verify_app_signature(JNIEnv* env) {
    if (env == nullptr) {
        return false;
    }

    static constexpr auto kActivityThreadCls = make_obf_str<0x11u>("android/app/ActivityThread");
    static constexpr auto kCurrentAppMethod = make_obf_str<0x22u>("currentApplication");
    static constexpr auto kCurrentAppSig = make_obf_str<0x33u>("()Landroid/app/Application;");
    static constexpr auto kContextCls = make_obf_str<0x44u>("android/content/Context");
    static constexpr auto kGetPkgNameMethod = make_obf_str<0x55u>("getPackageName");
    static constexpr auto kGetPkgNameSig = make_obf_str<0x66u>("()Ljava/lang/String;");
    static constexpr auto kGetPmMethod = make_obf_str<0x77u>("getPackageManager");
    static constexpr auto kGetPmSig = make_obf_str<0x88u>("()Landroid/content/pm/PackageManager;");
    static constexpr auto kBuildVersionCls = make_obf_str<0x99u>("android/os/Build$VERSION");
    static constexpr auto kSdkIntField = make_obf_str<0xAAu>("SDK_INT");
    static constexpr auto kPmCls = make_obf_str<0xBBu>("android/content/pm/PackageManager");
    static constexpr auto kGetPkgInfoMethod = make_obf_str<0xCCu>("getPackageInfo");
    static constexpr auto kGetPkgInfoSig = make_obf_str<0xDDu>("(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");
    static constexpr auto kPkgInfoCls = make_obf_str<0xEEu>("android/content/pm/PackageInfo");
    static constexpr auto kSignatureCls = make_obf_str<0x12u>("android/content/pm/Signature");
    static constexpr auto kToByteArrayMethod = make_obf_str<0x23u>("toByteArray");
    static constexpr auto kToByteArraySig = make_obf_str<0x34u>("()[B");

    static constexpr auto kSigningInfoField = make_obf_str<0x45u>("signingInfo");
    static constexpr auto kSigningInfoFieldSig = make_obf_str<0x56u>("Landroid/content/pm/SigningInfo;");
    static constexpr auto kSigningInfoCls = make_obf_str<0x67u>("android/content/pm/SigningInfo");
    static constexpr auto kHasMultipleSignersMethod = make_obf_str<0x78u>("hasMultipleSigners");
    static constexpr auto kHasMultipleSignersSig = make_obf_str<0x89u>("()Z");
    static constexpr auto kGetApkSignersMethod = make_obf_str<0x9Au>("getApkContentsSigners");
    static constexpr auto kGetSignersSig = make_obf_str<0xABu>("()[Landroid/content/pm/Signature;");
    static constexpr auto kGetHistoryMethod = make_obf_str<0xBCu>("getSigningCertificateHistory");
    static constexpr auto kSignaturesField = make_obf_str<0xCDu>("signatures");
    static constexpr auto kSignaturesFieldSig = make_obf_str<0xDEu>("[Landroid/content/pm/Signature;");

    // 1. Obtain Application Context via ActivityThread.currentApplication()
    jclass at_cls = env->FindClass(kActivityThreadCls.decode().c_str());
    if (clear_if_exception(env) || at_cls == nullptr) {
        return false;
    }

    jmethodID current_app_mid = env->GetStaticMethodID(
        at_cls, kCurrentAppMethod.decode().c_str(), kCurrentAppSig.decode().c_str());
    if (clear_if_exception(env) || current_app_mid == nullptr) {
        env->DeleteLocalRef(at_cls);
        return false;
    }

    jobject app_context = env->CallStaticObjectMethod(at_cls, current_app_mid);
    env->DeleteLocalRef(at_cls);
    if (clear_if_exception(env) || app_context == nullptr) {
        if (app_context != nullptr) {
            env->DeleteLocalRef(app_context);
        }
        return false;
    }

    // 2. Obtain package name & PackageManager
    jclass ctx_cls = env->FindClass(kContextCls.decode().c_str());
    if (clear_if_exception(env) || ctx_cls == nullptr) {
        env->DeleteLocalRef(app_context);
        return false;
    }

    jmethodID get_pkg_name_mid = env->GetMethodID(
        ctx_cls, kGetPkgNameMethod.decode().c_str(), kGetPkgNameSig.decode().c_str());
    jmethodID get_pm_mid = env->GetMethodID(
        ctx_cls, kGetPmMethod.decode().c_str(), kGetPmSig.decode().c_str());
    env->DeleteLocalRef(ctx_cls);
    if (clear_if_exception(env) || get_pkg_name_mid == nullptr || get_pm_mid == nullptr) {
        env->DeleteLocalRef(app_context);
        return false;
    }

    jobject pkg_name = env->CallObjectMethod(app_context, get_pkg_name_mid);
    if (clear_if_exception(env) || pkg_name == nullptr) {
        if (pkg_name != nullptr) {
            env->DeleteLocalRef(pkg_name);
        }
        env->DeleteLocalRef(app_context);
        return false;
    }

    jobject pm = env->CallObjectMethod(app_context, get_pm_mid);
    env->DeleteLocalRef(app_context);
    if (clear_if_exception(env) || pm == nullptr) {
        if (pm != nullptr) {
            env->DeleteLocalRef(pm);
        }
        env->DeleteLocalRef(pkg_name);
        return false;
    }

    // 3. Read Build.VERSION.SDK_INT
    jclass version_cls = env->FindClass(kBuildVersionCls.decode().c_str());
    if (clear_if_exception(env) || version_cls == nullptr) {
        env->DeleteLocalRef(pm);
        env->DeleteLocalRef(pkg_name);
        return false;
    }

    jfieldID sdk_int_fid = env->GetStaticFieldID(version_cls, kSdkIntField.decode().c_str(), "I");
    if (clear_if_exception(env) || sdk_int_fid == nullptr) {
        env->DeleteLocalRef(version_cls);
        env->DeleteLocalRef(pm);
        env->DeleteLocalRef(pkg_name);
        return false;
    }

    const jint sdk_int = env->GetStaticIntField(version_cls, sdk_int_fid);
    env->DeleteLocalRef(version_cls);
    if (clear_if_exception(env)) {
        env->DeleteLocalRef(pm);
        env->DeleteLocalRef(pkg_name);
        return false;
    }

    // 4. Call PackageManager.getPackageInfo(packageName, flags)
    jclass pm_cls = env->FindClass(kPmCls.decode().c_str());
    if (clear_if_exception(env) || pm_cls == nullptr) {
        env->DeleteLocalRef(pm);
        env->DeleteLocalRef(pkg_name);
        return false;
    }

    jmethodID get_pkg_info_mid = env->GetMethodID(
        pm_cls, kGetPkgInfoMethod.decode().c_str(), kGetPkgInfoSig.decode().c_str());
    env->DeleteLocalRef(pm_cls);
    if (clear_if_exception(env) || get_pkg_info_mid == nullptr) {
        env->DeleteLocalRef(pm);
        env->DeleteLocalRef(pkg_name);
        return false;
    }

    constexpr jint kGetSignaturesFlag = 0x00000040;          // PackageManager.GET_SIGNATURES
    constexpr jint kGetSigningCertificatesFlag = 0x08000000; // PackageManager.GET_SIGNING_CERTIFICATES
    const jint flags = (sdk_int >= 28) ? kGetSigningCertificatesFlag : kGetSignaturesFlag;

    jobject pkg_info = env->CallObjectMethod(pm, get_pkg_info_mid, pkg_name, flags);
    env->DeleteLocalRef(pm);
    env->DeleteLocalRef(pkg_name);
    if (clear_if_exception(env) || pkg_info == nullptr) {
        if (pkg_info != nullptr) {
            env->DeleteLocalRef(pkg_info);
        }
        return false;
    }

    // 5. Resolve Signature.toByteArray()
    jclass sig_cls = env->FindClass(kSignatureCls.decode().c_str());
    if (clear_if_exception(env) || sig_cls == nullptr) {
        env->DeleteLocalRef(pkg_info);
        return false;
    }

    jmethodID to_byte_array_mid = env->GetMethodID(
        sig_cls, kToByteArrayMethod.decode().c_str(), kToByteArraySig.decode().c_str());
    env->DeleteLocalRef(sig_cls);
    if (clear_if_exception(env) || to_byte_array_mid == nullptr) {
        env->DeleteLocalRef(pkg_info);
        return false;
    }

    jclass pkg_info_cls = env->FindClass(kPkgInfoCls.decode().c_str());
    if (clear_if_exception(env) || pkg_info_cls == nullptr) {
        env->DeleteLocalRef(pkg_info);
        return false;
    }

    bool verified = false;

    if (sdk_int >= 28) {
        jfieldID signing_info_fid = env->GetFieldID(
            pkg_info_cls, kSigningInfoField.decode().c_str(), kSigningInfoFieldSig.decode().c_str());
        env->DeleteLocalRef(pkg_info_cls);
        if (clear_if_exception(env) || signing_info_fid == nullptr) {
            env->DeleteLocalRef(pkg_info);
            return false;
        }

        jobject signing_info = env->GetObjectField(pkg_info, signing_info_fid);
        env->DeleteLocalRef(pkg_info);
        if (clear_if_exception(env) || signing_info == nullptr) {
            if (signing_info != nullptr) {
                env->DeleteLocalRef(signing_info);
            }
            return false;
        }

        jclass signing_info_cls = env->FindClass(kSigningInfoCls.decode().c_str());
        if (clear_if_exception(env) || signing_info_cls == nullptr) {
            env->DeleteLocalRef(signing_info);
            return false;
        }

        jmethodID has_multi_mid = env->GetMethodID(
            signing_info_cls, kHasMultipleSignersMethod.decode().c_str(), kHasMultipleSignersSig.decode().c_str());
        jmethodID get_apk_signers_mid = env->GetMethodID(
            signing_info_cls, kGetApkSignersMethod.decode().c_str(), kGetSignersSig.decode().c_str());
        jmethodID get_history_mid = env->GetMethodID(
            signing_info_cls, kGetHistoryMethod.decode().c_str(), kGetSignersSig.decode().c_str());
        env->DeleteLocalRef(signing_info_cls);

        if (clear_if_exception(env) || has_multi_mid == nullptr ||
            get_apk_signers_mid == nullptr || get_history_mid == nullptr) {
            env->DeleteLocalRef(signing_info);
            return false;
        }

        const jboolean has_multiple = env->CallBooleanMethod(signing_info, has_multi_mid);
        if (clear_if_exception(env)) {
            env->DeleteLocalRef(signing_info);
            return false;
        }

        jobjectArray apk_signers = static_cast<jobjectArray>(
            env->CallObjectMethod(signing_info, get_apk_signers_mid));
        if (!clear_if_exception(env) && apk_signers != nullptr) {
            const jsize count = env->GetArrayLength(apk_signers);
            if (!clear_if_exception(env) && count == 1 && !has_multiple) {
                jobject sig0 = env->GetObjectArrayElement(apk_signers, 0);
                if (!clear_if_exception(env) && sig0 != nullptr) {
                    verified = verify_signature_object(env, sig0, to_byte_array_mid);
                    env->DeleteLocalRef(sig0);
                }
            }
            env->DeleteLocalRef(apk_signers);
        }

        // Support rotated keys (API 28+ signing certificate history) when not multi-signer
        if (!verified && !has_multiple) {
            jobjectArray history = static_cast<jobjectArray>(
                env->CallObjectMethod(signing_info, get_history_mid));
            if (!clear_if_exception(env) && history != nullptr) {
                const jsize count = env->GetArrayLength(history);
                if (!clear_if_exception(env) && count > 0) {
                    for (jsize i = 0; i < count; ++i) {
                        jobject sig_elem = env->GetObjectArrayElement(history, i);
                        if (clear_if_exception(env) || sig_elem == nullptr) {
                            if (sig_elem != nullptr) {
                                env->DeleteLocalRef(sig_elem);
                            }
                            break;
                        }
                        const bool ok = verify_signature_object(env, sig_elem, to_byte_array_mid);
                        env->DeleteLocalRef(sig_elem);
                        if (ok) {
                            verified = true;
                            break;
                        }
                    }
                }
                env->DeleteLocalRef(history);
            }
        }

        env->DeleteLocalRef(signing_info);
    } else {
        jfieldID signatures_fid = env->GetFieldID(
            pkg_info_cls, kSignaturesField.decode().c_str(), kSignaturesFieldSig.decode().c_str());
        env->DeleteLocalRef(pkg_info_cls);
        if (clear_if_exception(env) || signatures_fid == nullptr) {
            env->DeleteLocalRef(pkg_info);
            return false;
        }

        jobjectArray signatures = static_cast<jobjectArray>(
            env->GetObjectField(pkg_info, signatures_fid));
        env->DeleteLocalRef(pkg_info);
        if (clear_if_exception(env) || signatures == nullptr) {
            if (signatures != nullptr) {
                env->DeleteLocalRef(signatures);
            }
            return false;
        }

        const jsize count = env->GetArrayLength(signatures);
        if (!clear_if_exception(env) && count == 1) {
            jobject sig0 = env->GetObjectArrayElement(signatures, 0);
            if (!clear_if_exception(env) && sig0 != nullptr) {
                verified = verify_signature_object(env, sig0, to_byte_array_mid);
                env->DeleteLocalRef(sig0);
            }
        }
        env->DeleteLocalRef(signatures);
    }

    return verified;
}

} // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* /*reserved*/) {
    if (vm == nullptr) {
        terminate_app();
    }

    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        terminate_app();
    }

    if (!verify_app_signature(env)) {
        terminate_app();
    }

    return JNI_VERSION_1_6;
}
