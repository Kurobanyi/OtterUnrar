#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <chrono>
#include <vector>
#include "rar.hpp"

#ifndef RAR_SMP
#error "Compile with -DRAR_SMP to measure 1T and 4T"
#endif
int main(int argc, char** argv) {
    _SSE_Version = SSE_NONE; // Historical scalar baseline on x86-64.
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
    std::printf("CRC32 (%zu MiB):    %.2f ms  (%.1f MiB/s)  hash=0x%08x\n",
                mb, crc_s * 1000.0, (double)mb / crc_s, c);

    ThreadPool pool(4);
    byte single[32];
    for (uint threads : {1U, 4U}) {
        blake2sp_state st;
        blake2sp_init(&st);
        st.MaxThreads = threads;
        st.ThPool = threads == 1 ? nullptr : &pool;
        auto start = std::chrono::steady_clock::now();
        blake2sp_update(&st, data.data(), size);
        byte digest[32];
        blake2sp_final(&st, digest);
        double seconds = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - start).count();
        if (threads == 1)
            std::memcpy(single, digest, sizeof single);
        else if (std::memcmp(single, digest, sizeof single) != 0)
            return 1;
        std::printf("BLAKE2sp %uT (%zu MiB): %.2f ms  (%.1f MiB/s)  hash=",
                    threads, mb, seconds * 1000, mb / seconds);
        for (byte b : digest)
            std::printf("%02x", (unsigned)b);
        std::puts("");
    }
    return 0;
}
