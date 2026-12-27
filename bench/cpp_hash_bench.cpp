#include <cstdio>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <chrono>
#include <vector>
#include "rar.hpp"

SSE_VERSION _SSE_Version = SSE_NONE;
int main(int argc, char** argv) {
    size_t mb = (argc > 1) ? std::strtoull(argv[1], nullptr, 10) : 256;
    size_t size = mb * 1024 * 1024;
    std::vector<byte> data(size);
    uint64_t state = 0x123456789ABCDEF0ULL;
    for (size_t i = 0; i < size; ++i) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        data[i] = static_cast<byte>(state >> 32);
    }

    auto t0 = std::chrono::steady_clock::now();
    uint c = CRC32(0xffffffff, data.data(), size) ^ 0xffffffff;
    auto t1 = std::chrono::steady_clock::now();
    double crc_s = std::chrono::duration<double>(t1 - t0).count();
    std::printf("CRC32 (%zu MB):    %.2f ms  (%.1f MB/s)  hash=0x%08x\n",
                mb, crc_s * 1000.0, (double)mb / crc_s, c);

    blake2sp_state st;
    blake2sp_init(&st);
    #ifdef RAR_SMP
    st.MaxThreads = 1;
    st.ThPool = nullptr;
#endif
    auto t2 = std::chrono::steady_clock::now();
    blake2sp_update(&st, data.data(), size);
    byte digest[32];
    blake2sp_final(&st, digest);
    auto t3 = std::chrono::steady_clock::now();
    double b2_s = std::chrono::duration<double>(t3 - t2).count();
    std::printf("BLAKE2sp (%zu MB): %.2f ms  (%.1f MB/s)  hash=%02x%02x%02x%02x...\n",
                mb, b2_s * 1000.0, (double)mb / b2_s,
                digest[0], digest[1], digest[2], digest[3]);
    return 0;
}
