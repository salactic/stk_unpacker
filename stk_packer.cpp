#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cstdint>
#include <iomanip>
#include <cstring>
#include <numeric>
#include <algorithm>
#include <filesystem>
#include <stdexcept>
#include <array>
#include <thread>
#include <mutex>
#include <atomic>
#include <unordered_set>
#include <limits>
#include <zlib.h>

// LZMA SDK headers
extern "C" {
#include "c/LzmaEnc.h"
#include "c/LzmaLib.h"
}

// CRC32 calculation
struct Crc32TableHolder {
    std::array<uint32_t, 256> table;

    Crc32TableHolder() {
        const uint32_t poly = 0xEDB88320;

        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t crc_entry = i;
            for (int j = 0; j < 8; ++j) {
                if (crc_entry & 1) {
                    crc_entry = (crc_entry >> 1) ^ poly;
                } else {
                    crc_entry = crc_entry >> 1;
                }
            }
            table[i] = crc_entry;
        }
    }
};

inline static uint32_t compute_crc32(const std::vector<uint8_t>& buf, uint32_t initial_crc = 0) {
    static const Crc32TableHolder crc_table_holder;
    uint32_t crc = ~initial_crc;

    for (size_t i = 0; i < buf.size(); ++i) {
        uint8_t byte = buf[i];
        crc = crc_table_holder.table[(crc ^ byte) & 0xFF] ^ (crc >> 8);
    }

    return ~crc;
}

inline static void xor_crypt(std::vector<uint8_t>& buffer, uint32_t key) {
    if (buffer.empty()) return;
    uint8_t key_bytes[4];
    memcpy(key_bytes, &key, 4);
    for (size_t i = 0; i < buffer.size(); ++i) {
        buffer[i] ^= key_bytes[i & 3];
    }
}

// --- Compression Method Tagging & Cache Structures ---
enum class CompressionMethod : uint8_t {
    Zlib = 1,
    Lzma = 2
};

constexpr CompressionMethod ACTIVE_COMPRESSION = CompressionMethod::Zlib;
constexpr uint32_t CACHE_MAGIC = 0x434B5453; // "STKC"
constexpr uint32_t CACHE_FORMAT_VERSION = 1;

#pragma pack(push, 1)
struct CacheRecordHeader {
    uint32_t magic;
    uint32_t format_version;
    uint8_t compression_method;
    int64_t mtime_ticks;
    uint64_t uncompressed_size;
    uint32_t uncompressed_crc32;
    uint32_t compressed_crc32;
    uint32_t compressed_size;
    uint32_t rel_path_len;
};
#pragma pack(pop)

struct CacheEntry {
    CacheRecordHeader header{};
    std::string rel_path;
    std::vector<uint8_t> compressed_data;
};

static std::string hash_path_128_hex(const std::string& path) {
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 0x9e3779b97f4a7c15ULL;
    for (unsigned char c : path) {
        h1 ^= c;
        h1 *= 1099511628211ULL;
        h2 ^= c + 0x9e3779b97f4a7c15ULL + (h2 << 6) + (h2 >> 2);
    }
    auto mix = [](uint64_t z) {
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
        };
    h1 = mix(h1);
    h2 = mix(h2);

    static const char hex[] = "0123456789abcdef";
    std::string out(32, '0');
    for (int i = 0; i < 16; ++i) {
        out[i] = hex[(h1 >> ((15 - i) * 4)) & 0xF];
        out[16 + i] = hex[(h2 >> ((15 - i) * 4)) & 0xF];
    }
    return out;
}

static bool get_file_metadata(const std::filesystem::path& p, uint64_t& out_size, int64_t& out_mtime_ticks) {
    std::error_code ec;
    out_size = std::filesystem::file_size(p, ec);
    if (ec) return false;
    auto ftime = std::filesystem::last_write_time(p, ec);
    if (ec) return false;
    out_mtime_ticks = static_cast<int64_t>(ftime.time_since_epoch().count());
    return true;
}

static bool read_cache_entry(const std::filesystem::path& cache_path,
    const std::string& expected_rel_path,
    CacheEntry& out_entry) {
    std::ifstream ifs(cache_path, std::ios::binary | std::ios::ate);
    if (!ifs) return false;

    std::streamsize total_size = ifs.tellg();
    if (total_size < static_cast<std::streamsize>(sizeof(CacheRecordHeader))) {
        return false;
    }
    ifs.seekg(0, std::ios::beg);

    if (!ifs.read(reinterpret_cast<char*>(&out_entry.header), sizeof(CacheRecordHeader))) {
        return false;
    }

    if (out_entry.header.magic != CACHE_MAGIC ||
        out_entry.header.format_version != CACHE_FORMAT_VERSION ||
        out_entry.header.compression_method != static_cast<uint8_t>(ACTIVE_COMPRESSION)) {
        return false;
    }

    uint64_t expected_total = sizeof(CacheRecordHeader) +
        static_cast<uint64_t>(out_entry.header.rel_path_len) +
        static_cast<uint64_t>(out_entry.header.compressed_size);
    if (expected_total != static_cast<uint64_t>(total_size)) {
        return false;
    }

    out_entry.rel_path.resize(out_entry.header.rel_path_len);
    if (out_entry.header.rel_path_len > 0 &&
        !ifs.read(&out_entry.rel_path[0], out_entry.header.rel_path_len)) {
        return false;
    }
    if (out_entry.rel_path != expected_rel_path) {
        return false;
    }

    out_entry.compressed_data.resize(out_entry.header.compressed_size);
    if (out_entry.header.compressed_size > 0 &&
        !ifs.read(reinterpret_cast<char*>(out_entry.compressed_data.data()), out_entry.header.compressed_size)) {
        return false;
    }

    if (compute_crc32(out_entry.compressed_data) != out_entry.header.compressed_crc32) {
        return false;
    }

    return true;
}

static bool write_cache_entry_atomic(const std::filesystem::path& cache_path,
    const std::string& rel_path,
    int64_t mtime_ticks,
    uint64_t uncompressed_size,
    uint32_t uncompressed_crc32,
    uint32_t compressed_crc32,
    const std::vector<uint8_t>& compressed_data) {
    CacheRecordHeader hdr{};
    hdr.magic = CACHE_MAGIC;
    hdr.format_version = CACHE_FORMAT_VERSION;
    hdr.compression_method = static_cast<uint8_t>(ACTIVE_COMPRESSION);
    hdr.mtime_ticks = mtime_ticks;
    hdr.uncompressed_size = uncompressed_size;
    hdr.uncompressed_crc32 = uncompressed_crc32;
    hdr.compressed_crc32 = compressed_crc32;
    hdr.compressed_size = static_cast<uint32_t>(compressed_data.size());
    hdr.rel_path_len = static_cast<uint32_t>(rel_path.size());

    std::filesystem::path tmp_path = cache_path;
    tmp_path += ".tmp." + std::to_string(std::hash<std::thread::id>{}(std::this_thread::get_id()));

    {
        std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;

        ofs.write(reinterpret_cast<const char*>(&hdr), sizeof(CacheRecordHeader));
        if (!rel_path.empty()) {
            ofs.write(rel_path.data(), rel_path.size());
        }
        if (!compressed_data.empty()) {
            ofs.write(reinterpret_cast<const char*>(compressed_data.data()), compressed_data.size());
        }
        if (!ofs.good()) {
            ofs.close();
            std::error_code ec;
            std::filesystem::remove(tmp_path, ec);
            return false;
        }
    }

    std::error_code ec;
    std::filesystem::rename(tmp_path, cache_path, ec);
    if (ec) {
        std::filesystem::remove(tmp_path, ec);
        return false;
    }
    return true;
}

static bool is_path_inside_or_equal(const std::filesystem::path& candidate,
    const std::filesystem::path& root) {
    std::error_code ec;
    auto c = std::filesystem::weakly_canonical(candidate, ec);
    auto r = std::filesystem::weakly_canonical(root, ec);
    if (ec) {
        c = candidate.lexically_normal();
        r = root.lexically_normal();
    }
    auto it_r = r.begin();
    auto it_c = c.begin();
    for (; it_r != r.end(); ++it_r, ++it_c) {
        if (it_c == c.end() || *it_r != *it_c) {
            return false;
        }
    }
    return true;
}

// --- File Structures ---
#pragma pack(push, 1)
struct StkPakHeader {
    uint8_t raw_flags_version_byte;
    uint32_t signature;
    uint8_t padding[8];
    uint32_t xor_key;
    uint32_t num_entries;
    uint32_t entry_table_size;
};
#pragma pack(pop)

const uint32_t STK_PAK_SIGNATURE = 0x00000008;

struct StkFileEntryInfo {
    std::string filename;
    uint32_t data_offset;
    uint32_t compressed_size_in_stk;
    uint32_t uncompressed_size;
    uint32_t crc32;
    uint16_t flags;
    std::vector<uint8_t> temp_compressed_data;
};

template<typename T>
inline static void append_value_le(std::vector<uint8_t>& buffer, T value) {
    const uint8_t* val_ptr = reinterpret_cast<const uint8_t*>(&value);
    buffer.insert(buffer.end(), val_ptr, val_ptr + sizeof(T));
}

inline static void append_string_raw(std::vector<uint8_t>& buffer, const std::string& str) {
    buffer.insert(buffer.end(), str.begin(), str.end());
}

// LZMA Compression Function
inline static bool compress_data_lzma(const std::vector<uint8_t>& uncompressed_data,
    std::vector<uint8_t>& compressed_data_with_props) {
    compressed_data_with_props.clear();
    if (uncompressed_data.empty()) {
        return true;
    }

    CLzmaEncProps props;
    LzmaEncProps_Init(&props);
    props.level = 9;
    props.dictSize = 1 << 24;
    props.numThreads = 1;

    std::vector<Byte> lzma_props_buffer(LZMA_PROPS_SIZE);
    SizeT lzma_props_size_actual = LZMA_PROPS_SIZE;

    SizeT compressed_data_only_len = static_cast<SizeT>(uncompressed_data.size() * 1.1) + 256;
    if (compressed_data_only_len < 256) compressed_data_only_len = 256;

    std::vector<Byte> compressed_data_only_buffer(compressed_data_only_len);

    SRes lzma_res = LzmaCompress(
        compressed_data_only_buffer.data(), &compressed_data_only_len,
        uncompressed_data.data(), uncompressed_data.size(),
        lzma_props_buffer.data(), &lzma_props_size_actual,
        props.level, props.dictSize, props.lc, props.lp, props.pb, props.fb, props.numThreads
    );

    if (lzma_res == SZ_OK) {
        if (lzma_props_size_actual != LZMA_PROPS_SIZE) {
            std::cerr << "LZMA Compress: Props size mismatch. Expected " << LZMA_PROPS_SIZE << ", got " << lzma_props_size_actual << std::endl;
            return false;
        }
        compressed_data_with_props.resize(LZMA_PROPS_SIZE + compressed_data_only_len);
        memcpy(compressed_data_with_props.data(), lzma_props_buffer.data(), LZMA_PROPS_SIZE);
        memcpy(compressed_data_with_props.data() + LZMA_PROPS_SIZE, compressed_data_only_buffer.data(), compressed_data_only_len);
        return true;
    } else {
        std::cerr << "LZMA Compression failed for a file of size " << uncompressed_data.size()
            << " with SRes code: " << lzma_res << std::endl;
        if (lzma_res == SZ_ERROR_OUTPUT_EOF) {
            std::cerr << "  (SZ_ERROR_OUTPUT_EOF: Insufficient buffer for compressed data. Tried buffer size: "
                << compressed_data_only_buffer.size() << ")" << std::endl;
        }
        return false;
    }
}

inline static bool compress_data_zlib(const std::vector<uint8_t>& uncompressed_data,
    std::vector<uint8_t>& compressed_data, const std::string& file_name) {
    compressed_data.clear();
    if (uncompressed_data.empty()) {
        return true;
    }
    uLongf buffer_size = compressBound(static_cast<uLong>(uncompressed_data.size()));
    compressed_data.resize(buffer_size);
    int result = compress2(compressed_data.data(), &buffer_size, uncompressed_data.data(), static_cast<uLong>(uncompressed_data.size()), Z_DEFAULT_COMPRESSION);
    compressed_data.resize(buffer_size);

    if (result == Z_BUF_ERROR) {
        std::cerr << "ZLIB ERROR: output buffer too small for " << file_name << std::endl;
        return false;
    }
    if (result == Z_MEM_ERROR) {
        std::cerr << "ZLIB ERROR: not enough memory for " << file_name << std::endl;
        return false;
    }
    if (result == Z_STREAM_ERROR) {
        std::cerr << "ZLIB ERROR: invalid level for " << file_name << std::endl;
        return false;
    }
    if (result == Z_OK) {
        return true;
    } else {
        std::cerr << "ZLIB ERROR: Unhandled result for " << file_name << std::endl;
        return false;
    }
}

static void print_usage(const char* prog_name) {
    std::cerr << "Usage: " << prog_name << " [options] <input_directory> <output_stk_file>\n"
        << "Options:\n"
        << "  --no-cache           Disable reading/writing compressed file cache\n"
        << "  --cache-dir <dir>    Directory for cached compressed files (default: <output_stk_file>.cache)\n"
        << "Example:\n"
        << "  " << prog_name << " ./my_assets_dir package.stk\n"
        << "  " << prog_name << " --no-cache ./my_assets_dir package.stk\n";
}

int main(int argc, char* argv[]) {
    bool use_cache = true;
    std::filesystem::path cache_dir_path;
    std::vector<std::string> positional_args;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--no-cache") {
            use_cache = false;
        } else if (arg == "--cache-dir") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --cache-dir requires a path argument." << std::endl;
                print_usage(argv[0]);
                return 1;
            }
            cache_dir_path = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Error: Unknown option: " << arg << std::endl;
            print_usage(argv[0]);
            return 1;
        } else {
            positional_args.push_back(arg);
        }
    }

    if (positional_args.size() != 2) {
        print_usage(argv[0]);
        return 1;
    }

    std::filesystem::path input_dir_path(positional_args[0]);
    std::filesystem::path output_stk_filepath(positional_args[1]);

    if (!std::filesystem::is_directory(input_dir_path)) {
        std::cerr << "Error: Input path is not a directory: " << input_dir_path << std::endl;
        return 1;
    }
    input_dir_path = std::filesystem::absolute(input_dir_path).lexically_normal();
    output_stk_filepath = std::filesystem::absolute(output_stk_filepath).lexically_normal();

    if (use_cache) {
        if (cache_dir_path.empty()) {
            cache_dir_path = output_stk_filepath;
            cache_dir_path += ".cache";
        } else {
            cache_dir_path = std::filesystem::absolute(cache_dir_path).lexically_normal();
        }
        std::error_code ec;
        std::filesystem::create_directories(cache_dir_path, ec);
        if (ec) {
            std::cerr << "Warning: Could not create cache directory " << cache_dir_path
                << " (" << ec.message() << "). Disabling cache." << std::endl;
            use_cache = false;
        }
    }

    // --- Phase 1: Collect file paths (serially) ---
    std::vector<std::filesystem::path> file_paths;
    std::cout << "Scanning directory for files: " << input_dir_path << std::endl;
    try {
        for (const auto& dir_entry : std::filesystem::recursive_directory_iterator(input_dir_path)) {
            if (!dir_entry.is_regular_file()) continue;
            const auto& p = dir_entry.path();
            if (p.lexically_normal() == output_stk_filepath) continue;
            if (use_cache && is_path_inside_or_equal(p, cache_dir_path)) continue;
            file_paths.push_back(p);
        }
    }
    catch (const std::filesystem::filesystem_error& e) {
        std::cerr << "Filesystem error during scan: " << e.what() << std::endl;
        return 1;
    }
    std::cout << "Found " << file_paths.size() << " files to process." << std::endl;

    // --- Phase 2: Read and compress files (or load from cache) in parallel ---
    const unsigned int num_threads = std::max(1u, std::thread::hardware_concurrency());
    std::cout << "Using " << num_threads << " threads ("
        << (use_cache ? ("cache enabled: " + cache_dir_path.string()) : "cache disabled")
        << ")." << std::endl;

    std::vector<StkFileEntryInfo> all_entries_info;
    std::unordered_set<std::string> active_cache_filenames;
    std::mutex results_mutex;
    std::mutex cache_set_mutex;
    std::atomic<size_t> next_file_index = 0;
    std::atomic<int> progress_counter = 0;
    std::atomic<size_t> cache_mtime_hits = 0;
    std::atomic<size_t> cache_hash_hits = 0;
    std::atomic<size_t> cache_misses = 0;
    std::mutex cout_mutex;

    auto worker_function = [&]() {
        while (true) {
            size_t file_index = next_file_index.fetch_add(1);
            if (file_index >= file_paths.size()) {
                break;
            }

            const auto& full_path = file_paths[file_index];
            std::filesystem::path relative_path_fs = std::filesystem::relative(full_path, input_dir_path);
            std::string relative_path_str = relative_path_fs.generic_string();

            StkFileEntryInfo entry{};
            entry.filename = relative_path_str;

            uint64_t file_size = 0;
            int64_t mtime_ticks = 0;
            if (!get_file_metadata(full_path, file_size, mtime_ticks)) {
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "  Warning: Could not stat file: " << full_path << ". Skipping." << std::endl;
                continue;
            }
            if (file_size > std::numeric_limits<uint32_t>::max()) {
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "  Warning: File exceeds 4GB STK limit: " << full_path << ". Skipping." << std::endl;
                continue;
            }

            entry.uncompressed_size = static_cast<uint32_t>(file_size);

            std::filesystem::path cache_file_path;
            CacheEntry cached;
            bool has_valid_cache_entry = false;
            bool reused_from_cache = false;

            if (use_cache) {
                std::string cache_filename = hash_path_128_hex(relative_path_str) + ".stkcache";
                cache_file_path = cache_dir_path / cache_filename;
                {
                    std::lock_guard<std::mutex> lock(cache_set_mutex);
                    active_cache_filenames.insert(cache_filename);
                }

                has_valid_cache_entry = read_cache_entry(cache_file_path, relative_path_str, cached);
                if (has_valid_cache_entry &&
                    cached.header.uncompressed_size == file_size &&
                    cached.header.mtime_ticks == mtime_ticks) {
                    entry.temp_compressed_data = std::move(cached.compressed_data);
                    entry.compressed_size_in_stk = static_cast<uint32_t>(entry.temp_compressed_data.size());
                    entry.crc32 = cached.header.compressed_crc32;
                    cache_mtime_hits.fetch_add(1);
                    reused_from_cache = true;
                }
            }

            if (!reused_from_cache) {
                std::ifstream file_reader(full_path, std::ios::binary);
                if (!file_reader) {
                    std::lock_guard<std::mutex> lock(cout_mutex);
                    std::cerr << "  Warning: Could not open file: " << full_path << ". Skipping." << std::endl;
                    continue;
                }

                std::vector<uint8_t> original_content(file_size);
                if (file_size > 0) {
                    if (!file_reader.read(reinterpret_cast<char*>(original_content.data()), static_cast<std::streamsize>(file_size))) {
                        std::lock_guard<std::mutex> lock(cout_mutex);
                        std::cerr << "  Warning: Could not read file: " << full_path << ". Skipping." << std::endl;
                        continue;
                    }
                }
                file_reader.close();

                uint32_t uncompressed_crc = use_cache ? compute_crc32(original_content) : 0;

                if (use_cache && has_valid_cache_entry &&
                    cached.header.uncompressed_size == file_size &&
                    cached.header.uncompressed_crc32 == uncompressed_crc) {
                    entry.temp_compressed_data = std::move(cached.compressed_data);
                    entry.compressed_size_in_stk = static_cast<uint32_t>(entry.temp_compressed_data.size());
                    entry.crc32 = cached.header.compressed_crc32;

                    // Update cached timestamp so subsequent runs use the Tier 1 fast path
                    write_cache_entry_atomic(cache_file_path, relative_path_str, mtime_ticks,
                        file_size, uncompressed_crc, entry.crc32, entry.temp_compressed_data);
                    cache_hash_hits.fetch_add(1);
                } else {
                    bool compressed_ok = false;
                    if constexpr (ACTIVE_COMPRESSION == CompressionMethod::Lzma) {
                        compressed_ok = compress_data_lzma(original_content, entry.temp_compressed_data);
                    } else {
                        compressed_ok = compress_data_zlib(original_content, entry.temp_compressed_data, entry.filename);
                    }

                    if (!compressed_ok) {
                        std::lock_guard<std::mutex> lock(cout_mutex);
                        std::cerr << "  Error: compression failed for " << relative_path_str << ". Skipping." << std::endl;
                        continue;
                    }

                    entry.compressed_size_in_stk = static_cast<uint32_t>(entry.temp_compressed_data.size());
                    entry.crc32 = compute_crc32(entry.temp_compressed_data);

                    if (use_cache) {
                        write_cache_entry_atomic(cache_file_path, relative_path_str, mtime_ticks,
                            file_size, uncompressed_crc, entry.crc32, entry.temp_compressed_data);
                    }
                    cache_misses.fetch_add(1);
                }
            }

            {
                std::lock_guard<std::mutex> lock(results_mutex);
                all_entries_info.push_back(std::move(entry));
            }

            int processed_count = progress_counter.fetch_add(1) + 1;
            if (processed_count % 100 == 0 || processed_count == static_cast<int>(file_paths.size())) {
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cout << "Processed " << processed_count << " / " << file_paths.size() << " files..." << std::endl;
            }
        }
        };

    std::vector<std::thread> workers;
    for (unsigned int i = 0; i < num_threads; ++i) {
        workers.emplace_back(worker_function);
    }

    for (auto& worker : workers) {
        worker.join();
    }

    std::cout << "Processing complete. Collected " << all_entries_info.size() << " entries." << std::endl;
    if (use_cache) {
        std::cout << "  Cache stats -> Fast hits (mtime+size): " << cache_mtime_hits.load()
            << ", Hash hits (CRC32): " << cache_hash_hits.load()
            << ", Compressed (misses): " << cache_misses.load() << std::endl;

        // Prune stale .stkcache files for deleted source files
        std::error_code ec;
        for (const auto& dir_entry : std::filesystem::directory_iterator(cache_dir_path, ec)) {
            if (!dir_entry.is_regular_file()) continue;
            auto fname = dir_entry.path().filename().string();
            if (dir_entry.path().extension() == ".stkcache" &&
                active_cache_filenames.find(fname) == active_cache_filenames.end()) {
                std::filesystem::remove(dir_entry.path(), ec);
            }
        }
    }

    // --- Phase 3: Categorize and order entries ---
    std::vector<StkFileEntryInfo> resources_entries_info;
    std::vector<StkFileEntryInfo> other_entries_info;
    for (auto& entry : all_entries_info) {
        if (entry.filename.rfind("Resources/", 0) == 0) {
            resources_entries_info.push_back(std::move(entry));
        } else {
            other_entries_info.push_back(std::move(entry));
        }
    }

    std::vector<StkFileEntryInfo> final_ordered_entries_info;
    final_ordered_entries_info.reserve(resources_entries_info.size() + other_entries_info.size());
    final_ordered_entries_info.insert(final_ordered_entries_info.end(),
        std::make_move_iterator(resources_entries_info.begin()),
        std::make_move_iterator(resources_entries_info.end()));
    final_ordered_entries_info.insert(final_ordered_entries_info.end(),
        std::make_move_iterator(other_entries_info.begin()),
        std::make_move_iterator(other_entries_info.end()));

    // --- Phase 4: Calculate offsets and flags ---
    std::vector<std::vector<uint8_t>> all_xored_file_data_blocks;
    all_xored_file_data_blocks.reserve(final_ordered_entries_info.size());
    uint32_t current_data_offset_accumulator = 0;

    for (auto& entry_info : final_ordered_entries_info) {
        entry_info.data_offset = current_data_offset_accumulator;
        entry_info.flags = 0x0004;
        current_data_offset_accumulator += entry_info.compressed_size_in_stk;
    }

    // --- Phase 5: Construct Entry Table ---
    std::vector<uint8_t> entry_table_raw_buffer;
    for (const auto& entry_info : final_ordered_entries_info) {
        if (entry_info.filename.length() > 2048) {
            std::cerr << "Warning: Filename too long: " << entry_info.filename << std::endl;
        }
        append_value_le<uint32_t>(entry_table_raw_buffer, static_cast<uint32_t>(entry_info.filename.length()));
        append_string_raw(entry_table_raw_buffer, entry_info.filename);
        append_value_le<uint32_t>(entry_table_raw_buffer, entry_info.data_offset);
        append_value_le<uint32_t>(entry_table_raw_buffer, entry_info.compressed_size_in_stk);
        append_value_le<uint32_t>(entry_table_raw_buffer, entry_info.uncompressed_size);
        append_value_le<uint32_t>(entry_table_raw_buffer, entry_info.crc32);
        append_value_le<uint16_t>(entry_table_raw_buffer, entry_info.flags);
    }

    // --- Phase 6: XOR Encryption ---
    uint32_t xor_key = compute_crc32(entry_table_raw_buffer);
    uint32_t final_entry_table_size = static_cast<uint32_t>(entry_table_raw_buffer.size());

    std::vector<uint8_t> entry_table_xored_buffer = entry_table_raw_buffer;
    if (final_entry_table_size > 0) {
        xor_crypt(entry_table_xored_buffer, xor_key);
    }

    for (auto& entry_info : final_ordered_entries_info) {
        xor_crypt(entry_info.temp_compressed_data, xor_key);
        all_xored_file_data_blocks.push_back(std::move(entry_info.temp_compressed_data));
    }

    // --- Phase 7: Construct Header ---
    StkPakHeader header;
    header.raw_flags_version_byte = (ACTIVE_COMPRESSION == CompressionMethod::Lzma ? 0x10 : 0x00) | 0x06;
    header.signature = STK_PAK_SIGNATURE;
    memset(header.padding, 0x20, sizeof(header.padding));
    header.xor_key = xor_key;
    header.num_entries = static_cast<uint32_t>(final_ordered_entries_info.size());
    header.entry_table_size = final_entry_table_size + sizeof(StkPakHeader);

    // --- Phase 8: Write to output .stk file ---
    std::cout << "Writing final STK file: " << output_stk_filepath << std::endl;
    std::ofstream ofs(output_stk_filepath, std::ios::binary);
    if (!ofs) {
        std::cerr << "Error: Could not open output file for writing: " << output_stk_filepath << std::endl;
        return 1;
    }

    ofs.write(reinterpret_cast<const char*>(&header), sizeof(StkPakHeader));
    if (final_entry_table_size > 0) {
        ofs.write(reinterpret_cast<const char*>(entry_table_xored_buffer.data()), entry_table_xored_buffer.size());
    }

    for (const auto& data_block : all_xored_file_data_blocks) {
        if (!data_block.empty()) {
            ofs.write(reinterpret_cast<const char*>(data_block.data()), data_block.size());
        }
    }

    ofs.close();
    std::cout << "Successfully created STK file: " << output_stk_filepath << std::endl;
    std::cout << "  Version: " << (int)(header.raw_flags_version_byte & 0x0F)
        << ", Flags: 0x" << std::hex << (int)(header.raw_flags_version_byte & 0xF0) << std::dec << std::endl;
    std::cout << "  XOR Key: 0x" << std::hex << header.xor_key << std::dec << std::endl;
    std::cout << "  Entries: " << header.num_entries << std::endl;
    std::cout << "  Entry Table Size (raw): " << header.entry_table_size << " bytes" << std::endl;
    uint64_t total_data_size = 0;
    for (const auto& block : all_xored_file_data_blocks) total_data_size += block.size();
    std::cout << "  Total File Data Size (xored, compressed): " << total_data_size << " bytes" << std::endl;

    time_t timestamp;
    time(&timestamp);
    std::cout << ctime(&timestamp);
    return 0;
}
