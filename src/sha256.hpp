// SHA-256 / HMAC-SHA256 / PBKDF2-HMAC-SHA256 - public-domain style minimal implementation.
#pragma once
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

namespace dv {

static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

class Sha256 {
public:
    Sha256() { reset(); }
    void reset() {
        h_[0]=0x6a09e667; h_[1]=0xbb67ae85; h_[2]=0x3c6ef372; h_[3]=0xa54ff53a;
        h_[4]=0x510e527f; h_[5]=0x9b05688c; h_[6]=0x1f83d9ab; h_[7]=0x5be0cd19;
        len_ = 0; buflen_ = 0;
    }
    void update(const void* data, size_t n) {
        const uint8_t* p = (const uint8_t*)data;
        len_ += (uint64_t)n * 8;
        while (n > 0) {
            size_t take = 64 - buflen_; if (take > n) take = n;
            memcpy(buf_ + buflen_, p, take); buflen_ += take; p += take; n -= take;
            if (buflen_ == 64) { compress(buf_); buflen_ = 0; }
        }
    }
    void update(const std::string& s) { update(s.data(), s.size()); }
    void final(uint8_t out[32]) {
        uint64_t bits = len_;
        uint8_t pad = 0x80; update(&pad, 1);
        uint8_t zero = 0;
        while (buflen_ != 56) update(&zero, 1);
        uint8_t lb[8]; for (int i = 0; i < 8; ++i) lb[i] = (uint8_t)(bits >> (56 - 8*i));
        // write length directly without altering len_ semantics
        for (int i = 0; i < 8; ++i) buf_[56+i] = lb[i];
        compress(buf_); buflen_ = 0;
        for (int i = 0; i < 8; ++i) {
            out[4*i] = (uint8_t)(h_[i] >> 24); out[4*i+1] = (uint8_t)(h_[i] >> 16);
            out[4*i+2] = (uint8_t)(h_[i] >> 8); out[4*i+3] = (uint8_t)(h_[i]);
        }
    }
private:
    uint32_t h_[8]; uint64_t len_; uint8_t buf_[64]; size_t buflen_;
    static uint32_t load32(const uint8_t* p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
    void compress(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) w[i] = load32(p + 4*i);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h_[0],b=h_[1],c=h_[2],d=h_[3],e=h_[4],f=h_[5],g=h_[6],hh=h_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h_[0]+=a; h_[1]+=b; h_[2]+=c; h_[3]+=d; h_[4]+=e; h_[5]+=f; h_[6]+=g; h_[7]+=hh;
    }
};

static inline std::string to_hex(const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef";
    std::string s; s.resize(n*2);
    for (size_t i = 0; i < n; ++i) { s[2*i] = H[p[i] >> 4]; s[2*i+1] = H[p[i] & 15]; }
    return s;
}
static inline std::string sha256_hex(const void* data, size_t n) {
    Sha256 s; s.update(data, n); uint8_t o[32]; s.final(o); return to_hex(o, 32);
}
static inline std::string sha256_hex(const std::string& s) { return sha256_hex(s.data(), s.size()); }

static inline void hmac_sha256(const uint8_t* key, size_t klen, const void* msg, size_t mlen, uint8_t out[32]) {
    uint8_t k[64]; memset(k, 0, 64);
    if (klen > 64) { Sha256 s; s.update(key, klen); s.final(k); } else memcpy(k, key, klen);
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    Sha256 in; in.update(ipad, 64); in.update(msg, mlen); uint8_t ih[32]; in.final(ih);
    Sha256 ou; ou.update(opad, 64); ou.update(ih, 32); ou.final(out);
}
static inline std::vector<uint8_t> hmac_vec(const uint8_t* key, size_t klen, const std::string& msg) {
    std::vector<uint8_t> o(32); hmac_sha256(key, klen, msg.data(), msg.size(), o.data()); return o;
}
static inline std::vector<uint8_t> pbkdf2_hmac_sha256(const std::string& pw, const std::string& salt, int iters, size_t outlen) {
    std::vector<uint8_t> out; out.reserve(outlen);
    uint32_t block = 1;
    while (out.size() < outlen) {
        std::string s = salt; s.push_back((char)(block >> 24)); s.push_back((char)(block >> 16)); s.push_back((char)(block >> 8)); s.push_back((char)block);
        uint8_t u[32]; hmac_sha256((const uint8_t*)pw.data(), pw.size(), s.data(), s.size(), u);
        uint8_t t[32]; memcpy(t, u, 32);
        for (int i = 1; i < iters; ++i) { hmac_sha256((const uint8_t*)pw.data(), pw.size(), u, 32, u); for (int j = 0; j < 32; ++j) t[j] ^= u[j]; }
        for (int j = 0; j < 32 && out.size() < outlen; ++j) out.push_back(t[j]);
        ++block;
    }
    return out;
}

} // namespace dv
