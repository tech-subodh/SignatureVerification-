#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

// -----------------------------------------------------------------------------
// Direct Linux Syscall Wrappers (bypasses libc PLT/GOT & inline hooks)
// -----------------------------------------------------------------------------

inline int sys_openat_ro(const char* path) {
    return static_cast<int>(syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0));
}

inline ssize_t sys_read(int fd, void* buf, size_t count) {
    return static_cast<ssize_t>(syscall(SYS_read, fd, buf, count));
}

inline long sys_lseek(int fd, long offset, int whence) {
    return static_cast<long>(syscall(SYS_lseek, fd, offset, whence));
}

inline void sys_close(int fd) {
    syscall(SYS_close, fd);
}

inline ssize_t sys_readlinkat(const char* path, char* buf, size_t sz) {
    return static_cast<ssize_t>(syscall(SYS_readlinkat, AT_FDCWD, path, buf, sz));
}

[[noreturn]] void terminate_app() {
    const pid_t pid = static_cast<pid_t>(syscall(SYS_getpid));
    const pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
    syscall(SYS_tgkill, pid, tid, SIGKILL);
    syscall(SYS_exit_group, 137);
    __builtin_trap();
    for (;;) {}
}

// -----------------------------------------------------------------------------
// Compile-time XOR obfuscation helpers (no plaintext strings/hashes in .so)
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
// Architecture-independent endianness & bit rotation helpers
// -----------------------------------------------------------------------------

inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

inline uint16_t load_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8U);
}

inline uint32_t load_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24U) |
           (static_cast<uint32_t>(p[1]) << 16U) |
           (static_cast<uint32_t>(p[2]) << 8U) |
           static_cast<uint32_t>(p[3]);
}

inline void store_be32(uint32_t v, uint8_t* p) {
    p[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}

inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

inline uint64_t load_le64(const uint8_t* p) {
    return static_cast<uint64_t>(load_le32(p)) |
           (static_cast<uint64_t>(load_le32(p + 4)) << 32U);
}

inline void store_le32(uint32_t v, uint8_t* p) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

// -----------------------------------------------------------------------------
// Pure C++ MD5 (RFC 1321)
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
// Pure C++ SHA-1 (FIPS 180-4)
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
// Pure C++ SHA-256 (FIPS 180-4)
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
// Triple-hash certificate verification (SHA-1 + SHA-256 + MD5)
// -----------------------------------------------------------------------------

bool verify_certificate_bytes(const uint8_t* cert_data, size_t cert_len) {
    if (cert_data == nullptr || cert_len == 0U) {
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

// -----------------------------------------------------------------------------
// File & /proc helpers (pure syscalls, zero JNI)
// -----------------------------------------------------------------------------

bool read_exact(int fd, uint8_t* dst, size_t len) {
    size_t done = 0;
    while (done < len) {
        const ssize_t r = sys_read(fd, dst + done, len - done);
        if (r <= 0) {
            return false;
        }
        done += static_cast<size_t>(r);
    }
    return true;
}

std::string int_to_str(int v) {
    if (v <= 0) {
        return "0";
    }
    char tmp[16];
    int idx = 0;
    while (v > 0 && idx < 15) {
        tmp[idx++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    std::string out;
    out.reserve(static_cast<size_t>(idx));
    while (idx > 0) {
        out.push_back(tmp[--idx]);
    }
    return out;
}

bool starts_with(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string get_current_package_name() {
    static constexpr auto kCmdlinePath = make_obf_str<0x19u>("/proc/self/cmdline");
    const std::string path = kCmdlinePath.decode();
    const int fd = sys_openat_ro(path.c_str());
    if (fd < 0) {
        return "";
    }

    char buf[256]{};
    const ssize_t n = sys_read(fd, buf, sizeof(buf) - 1);
    sys_close(fd);
    if (n <= 0) {
        return "";
    }

    size_t end = 0;
    while (end < static_cast<size_t>(n) && buf[end] != '\0' && buf[end] != ':') {
        ++end;
    }
    return std::string(buf, end);
}

std::string find_base_apk_path() {
    const std::string pkg = get_current_package_name();
    if (pkg.empty()) {
        return "";
    }

    static constexpr auto kMapsPath = make_obf_str<0x2Bu>("/proc/self/maps");
    static constexpr auto kDataApp = make_obf_str<0x3Du>("/data/app/");
    static constexpr auto kMntExpand = make_obf_str<0x4Fu>("/mnt/expand/");
    static constexpr auto kBaseApk = make_obf_str<0x61u>("/base.apk");

    const std::string maps_path = kMapsPath.decode();
    const int fd = sys_openat_ro(maps_path.c_str());
    if (fd < 0) {
        return "";
    }

    const std::string p_data_app = kDataApp.decode();
    const std::string p_mnt_expand = kMntExpand.decode();
    const std::string s_base_apk = kBaseApk.decode();
    const std::string marker_dash = "/" + pkg + "-";
    const std::string marker_slash = "/" + pkg + "/";

    std::string carry;
    std::string found;
    char buf[4096];

    while (found.empty()) {
        const ssize_t n = sys_read(fd, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        carry.append(buf, static_cast<size_t>(n));

        size_t pos = 0;
        while (true) {
            const size_t nl = carry.find('\n', pos);
            if (nl == std::string::npos) {
                carry.erase(0, pos);
                break;
            }
            const std::string line = carry.substr(pos, nl - pos);
            pos = nl + 1;

            const size_t slash = line.find('/');
            if (slash == std::string::npos) {
                continue;
            }

            std::string p = line.substr(slash);
            while (!p.empty() && (p.back() == '\r' || p.back() == ' ' || p.back() == '\t')) {
                p.pop_back();
            }

            if ((starts_with(p, p_data_app) || starts_with(p, p_mnt_expand)) &&
                ends_with(p, s_base_apk) &&
                (p.find(marker_dash) != std::string::npos ||
                 p.find(marker_slash) != std::string::npos)) {
                found = p;
                break;
            }
        }
    }

    sys_close(fd);
    return found;
}

bool verify_real_fd_path(int fd, const std::string& expected_path) {
    static constexpr auto kFdDir = make_obf_str<0x73u>("/proc/self/fd/");
    const std::string link_path = kFdDir.decode() + int_to_str(fd);

    char real_path[512]{};
    const ssize_t n = sys_readlinkat(link_path.c_str(), real_path, sizeof(real_path) - 1);
    if (n <= 0) {
        return false;
    }
    real_path[n] = '\0';
    return expected_path == real_path;
}

// -----------------------------------------------------------------------------
// APK Signature Scheme v2 / v3 / v3.1 strict single-signer verification
// -----------------------------------------------------------------------------

bool verify_scheme_signers(const uint8_t* val, size_t val_len) {
    if (val_len < 4U) {
        return false;
    }
    const uint32_t signers_len = load_le32(val);
    if (signers_len == 0U || signers_len > val_len - 4U) {
        return false;
    }

    size_t s_off = 4U;
    const size_t s_end = 4U + static_cast<size_t>(signers_len);
    size_t signer_count = 0U;

    while (s_off < s_end) {
        if (s_end - s_off < 4U) {
            return false;
        }
        const uint32_t signer_len = load_le32(val + s_off);
        s_off += 4U;
        if (signer_len < 4U || signer_len > s_end - s_off) {
            return false;
        }

        const uint8_t* sp = val + s_off;
        s_off += static_cast<size_t>(signer_len);

        const uint32_t sd_len = load_le32(sp);
        if (sd_len < 8U || sd_len > signer_len - 4U) {
            return false;
        }
        const uint8_t* sd = sp + 4U;

        const uint32_t digests_len = load_le32(sd);
        if (digests_len > sd_len - 8U) {
            return false;
        }

        size_t c_off = 4U + static_cast<size_t>(digests_len);
        const uint32_t certs_len = load_le32(sd + c_off);
        c_off += 4U;
        if (certs_len < 4U || certs_len > sd_len - c_off) {
            return false;
        }

        const uint32_t cert_len = load_le32(sd + c_off);
        if (cert_len == 0U || cert_len > certs_len - 4U) {
            return false;
        }

        if (!verify_certificate_bytes(sd + c_off + 4U, static_cast<size_t>(cert_len))) {
            return false;
        }

        ++signer_count;
        if (signer_count > 1U) {
            // Reject multi-signer APKs
            return false;
        }
    }

    return signer_count == 1U;
}

bool verify_apk_signature() {
    const std::string apk_path = find_base_apk_path();
    if (apk_path.empty()) {
        return false;
    }

    const int fd = sys_openat_ro(apk_path.c_str());
    if (fd < 0) {
        return false;
    }

    if (!verify_real_fd_path(fd, apk_path)) {
        sys_close(fd);
        return false;
    }

    const long file_size = sys_lseek(fd, 0, SEEK_END);
    if (file_size < 64L) {
        sys_close(fd);
        return false;
    }

    // Locate ZIP EOCD within the last 65557 bytes
    const long search_size = (file_size < 65557L) ? file_size : 65557L;
    const long search_start = file_size - search_size;
    if (sys_lseek(fd, search_start, SEEK_SET) != search_start) {
        sys_close(fd);
        return false;
    }

    std::vector<uint8_t> tail(static_cast<size_t>(search_size));
    if (!read_exact(fd, tail.data(), tail.size())) {
        sys_close(fd);
        return false;
    }

    int64_t eocd_idx = -1;
    for (int64_t i = static_cast<int64_t>(tail.size()) - 22; i >= 0; --i) {
        if (load_le32(tail.data() + i) == 0x06054b50U) {
            const uint16_t comment_len = load_le16(tail.data() + i + 20);
            if (static_cast<int64_t>(tail.size()) - 22 - i == static_cast<int64_t>(comment_len)) {
                eocd_idx = i;
                break;
            }
        }
    }
    if (eocd_idx < 0) {
        sys_close(fd);
        return false;
    }

    const uint32_t cd_offset = load_le32(tail.data() + eocd_idx + 16);
    if (cd_offset < 32U || static_cast<uint64_t>(cd_offset) >= static_cast<uint64_t>(file_size)) {
        sys_close(fd);
        return false;
    }

    // Read 24-byte APK Signing Block footer right before Central Directory
    uint8_t footer[24];
    const long footer_off = static_cast<long>(cd_offset) - 24L;
    if (sys_lseek(fd, footer_off, SEEK_SET) != footer_off ||
        !read_exact(fd, footer, sizeof(footer))) {
        sys_close(fd);
        return false;
    }

    static constexpr auto kSigMagic = make_obf_str<0x85u>("APK Sig Block 42");
    const std::string magic = kSigMagic.decode();
    if (std::memcmp(footer + 8, magic.data(), 16U) != 0) {
        sys_close(fd);
        return false;
    }

    const uint64_t block_size_footer = load_le64(footer);
    if (block_size_footer < 24ULL ||
        block_size_footer > (16ULL * 1024ULL * 1024ULL) ||
        static_cast<uint64_t>(cd_offset) < block_size_footer + 8ULL) {
        sys_close(fd);
        return false;
    }

    const size_t total_block_len = static_cast<size_t>(block_size_footer + 8ULL);
    const long block_start = static_cast<long>(static_cast<uint64_t>(cd_offset) - total_block_len);
    std::vector<uint8_t> block(total_block_len);
    if (sys_lseek(fd, block_start, SEEK_SET) != block_start ||
        !read_exact(fd, block.data(), block.size())) {
        sys_close(fd);
        return false;
    }
    sys_close(fd);

    if (load_le64(block.data()) != block_size_footer) {
        return false;
    }

    size_t pos = 8U;
    const size_t end = block.size() - 24U;
    bool found_valid_scheme = false;

    while (pos < end) {
        if (end - pos < 12U) {
            return false;
        }
        const uint64_t pair_len = load_le64(block.data() + pos);
        pos += 8U;
        if (pair_len < 4ULL || pair_len > static_cast<uint64_t>(end - pos)) {
            return false;
        }

        const uint32_t id = load_le32(block.data() + pos);
        const uint8_t* val = block.data() + pos + 4U;
        const size_t val_len = static_cast<size_t>(pair_len - 4ULL);
        pos += static_cast<size_t>(pair_len);

        // Verify ALL present schemes: v2 (0x7109871a), v3 (0xf05368c0), v3.1 (0x1b93ad61)
        if (id == 0x7109871aU || id == 0xf05368c0U || id == 0x1b93ad61U) {
            if (!verify_scheme_signers(val, val_len)) {
                return false;
            }
            found_valid_scheme = true;
        }
    }

    return found_valid_scheme;
}

// -----------------------------------------------------------------------------
// Auto-executed Constructor (.init_array) — runs immediately on DT_NEEDED load
// -----------------------------------------------------------------------------

__attribute__((constructor, used))
static void init_runtime_guard() {
    if (!verify_apk_signature()) {
        terminate_app();
    }
}

} // namespace