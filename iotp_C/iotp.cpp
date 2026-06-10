#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <filesystem>
#include <zlib.h>
#include <openssl/evp.h>
#include <nlohmann/json.hpp>
#include <random>
#include <iomanip>
#include <omp.h>
#include <algorithm>
#include <cstring>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

using json = nlohmann::json;
namespace fs = std::filesystem;

// --- Utility per compatibilità e visualizzazione ---
uint32_t swap32(uint32_t val) { return __builtin_bswap32(val); }
uint64_t swap64(uint64_t val) { return __builtin_bswap64(val); }

class AppInterface {
public:
    static void progress_bar(size_t current, size_t total, const std::string& label) {
        if (total == 0) return;
        float percent = (float)current * 100 / total;
        if (percent > 100.0f) percent = 100.0f;
        int width = 30;
        int pos = (int)(width * (percent / 100.0f));
        
        std::cout << "\r" << std::left << std::setw(16) << label << " [" 
                  << std::string(pos, '#') << std::string(width - pos, '-') << "] " 
                  << std::fixed << std::setprecision(1) << percent << "%" << std::flush;
        if (current >= total) std::cout << std::endl;
    }

    static void print_help() {
        std::cout << "\n🛡️  Infinite OTP - GUIDA ALL'USO v1.0\n" << std::string(60, '-') << "\n";
        std::cout << "COMANDI DISPONIBILI:\n\n";
        
        std::cout << "1. newpad: Genera un nuovo file PAD di entropia.\n";
        std::cout << "   Utilizzo: iotp newpad [DIMENSIONE_MB]\n";
        std::cout << "   Esempio : iotp newpad 100\n\n";

        std::cout << "2. encode: Aggrega, comprime e cifra una cartella.\n";
        std::cout << "   Utilizzo: iotp encode [SORGENTE] [DESTINAZIONE] --id [N] --total [N] --split [MB]\n";
        std::cout << "   Esempio : iotp encode ./documenti ./backup_cifrato --id 1 --total 2 --split 5\n\n";

        std::cout << "3. decode: Decifra, decomprime ed estrae i file originali.\n";
        std::cout << "   Utilizzo: iotp decode [SORGENTE] [DESTINAZIONE]\n";
        std::cout << "   Esempio : iotp decode ./backup_cifrato ./file_recuperati\n\n";

        std::cout << "PARAMETRI:\n";
        std::cout << "   --id    : Il tuo ID numerico univoco (necessario per le corsie del PAD).\n";
        std::cout << "   --total : Numero totale di partecipanti che usano lo stesso PAD.\n";
        std::cout << "   --split : Divide l'output in blocchi della dimensione scelta (default 10MB).\n";
        std::cout << "   --ptr   : (Solo encode) Forza il punto di inizio nel PAD.\n"; // Delta: riga help
        std::cout << std::string(60, '-') << std::endl;
    }
};

class DynamicSeedOTP {
public:
    std::string pad_path, state_path, identity_label;
    size_t total_size, lane_start, lane_end, lane_size, ptr_write;
    int current_i, current_n;
    std::vector<size_t> used_pointers_history;

    DynamicSeedOTP(std::string p_path, int id_idx, int num_ids, std::string s_path = "state_dynamic.json") 
        : pad_path(p_path), state_path(s_path) {
        if (!fs::exists(pad_path)) throw std::runtime_error("File PAD non trovato.");
        total_size = fs::file_size(pad_path);
        configure_lane(id_idx, num_ids);
        load_state();
    }

    void configure_lane(int id_idx, int num_ids) {
        current_i = id_idx; current_n = num_ids;
        if (id_idx > 0 && num_ids > 1) {
            lane_size = total_size / num_ids;
            lane_start = (id_idx - 1) * lane_size;
            lane_end = (id_idx == num_ids) ? total_size : (lane_start + lane_size);
            identity_label = "id_" + std::to_string(id_idx);
        } else {
            lane_start = 0; lane_end = total_size;
            identity_label = "id_0";
        }
        lane_size = lane_end - lane_start;
    }

    void load_state() {
        ptr_write = lane_start;
        if (fs::exists(state_path)) {
            try {
                std::ifstream f(state_path);
                json data = json::parse(f);
                ptr_write = data.value("ptr_" + identity_label + "_write", lane_start);
                used_pointers_history = data.value("used_history_global", std::vector<size_t>{});
            } catch (...) {}
        }
    }

    void save_state() {
        json data = json::object();
        if (fs::exists(state_path)) {
            std::ifstream f_in(state_path);
            try { data = json::parse(f_in); } catch (...) {}
        }
        data["ptr_" + identity_label + "_write"] = ptr_write;
        data["used_history_global"] = used_pointers_history;
        std::ofstream f_out(state_path);
        f_out << data.dump(4);
    }

    std::vector<uint8_t> crypt_parallel(const std::vector<uint8_t>& data, size_t ptr, bool encrypt) {
        size_t len = data.size();
        std::vector<uint8_t> result(len);
        std::vector<uint8_t> seed(256);
        {
            std::ifstream f(pad_path, std::ios::binary);
            f.seekg(ptr);
            size_t bytes_to_end = lane_end - ptr;
            if (bytes_to_end >= 256) f.read((char*)seed.data(), 256);
            else {
                f.read((char*)seed.data(), bytes_to_end);
                f.seekg(lane_start);
                f.read((char*)seed.data() + bytes_to_end, 256 - bytes_to_end);
            }
        }
        size_t num_hashes = (len + 63) / 64;

        #pragma omp parallel
        {
            EVP_MD_CTX* ctx = EVP_MD_CTX_new();
            #pragma omp for schedule(static)
            for (long long h = 0; h < (long long)num_hashes; ++h) {
                unsigned char hash[64];
                unsigned int h_len;
                uint32_t counter = swap32((uint32_t)h);
                EVP_DigestInit_ex(ctx, EVP_sha512(), NULL);
                EVP_DigestUpdate(ctx, seed.data(), 256);
                EVP_DigestUpdate(ctx, &counter, 4);
                EVP_DigestFinal_ex(ctx, hash, &h_len);
                size_t start = h * 64;
                for (size_t j = 0; j < 64 && (start + j) < len; ++j) {
                    uint8_t k = hash[j];
                    if (encrypt) result[start + j] = ((data[start + j] + k) % 256) ^ k;
                    else result[start + j] = ((data[start + j] ^ k) - k + 256) % 256;
                }
            }
            EVP_MD_CTX_free(ctx);
        }
        return result;
    }
};

// --- Gestione Zlib con ProgressBar ---
std::vector<uint8_t> zlib_process(const std::vector<uint8_t>& data, bool compress) {
    z_stream zs; std::memset(&zs, 0, sizeof(zs));
    if (compress) deflateInit(&zs, 6); else inflateInit(&zs);
    zs.next_in = (Bytef*)data.data();
    zs.avail_in = data.size();
    
    std::vector<uint8_t> out;
    uint8_t buffer[256 * 1024];
    int ret;
    std::string label = compress ? "Compressione" : "Decompressione";

    do {
        zs.next_out = buffer;
        zs.avail_out = sizeof(buffer);
        ret = compress ? deflate(&zs, Z_FINISH) : inflate(&zs, Z_NO_FLUSH);
        out.insert(out.end(), buffer, buffer + (sizeof(buffer) - zs.avail_out));
        AppInterface::progress_bar(data.size() - zs.avail_in, data.size(), label);
    } while (ret == Z_OK);

    compress ? deflateEnd(&zs) : inflateEnd(&zs);
    AppInterface::progress_bar(data.size(), data.size(), label);
    return out;
}

// --- Funzione Encode ---
void process_send(DynamicSeedOTP& otp, std::string in_dir, std::string out_dir, int split_mb) {
    std::vector<fs::path> files;
    for (const auto& entry : fs::recursive_directory_iterator(in_dir)) 
        if (entry.is_regular_file()) files.push_back(entry.path());

    std::vector<uint8_t> raw;
    for (size_t i = 0; i < files.size(); ++i) {
        std::string rel = fs::relative(files[i], in_dir).string();
        std::ifstream f(files[i], std::ios::binary);
        std::vector<uint8_t> content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        uint32_t nl = swap32(rel.size());
        uint64_t cl = swap64(content.size());
        raw.insert(raw.end(), (uint8_t*)&nl, (uint8_t*)&nl + 4);
        raw.insert(raw.end(), rel.begin(), rel.end());
        raw.insert(raw.end(), (uint8_t*)&cl, (uint8_t*)&cl + 8);
        raw.insert(raw.end(), content.begin(), content.end());
        AppInterface::progress_bar(i + 1, files.size(), "Aggregazione");
    }

    std::vector<uint8_t> comp = zlib_process(raw, true);
    size_t split_bytes = (size_t)split_mb * 1024 * 1024;
    int chunks = (comp.size() + split_bytes - 1) / split_bytes;

    if (!fs::exists(out_dir)) fs::create_directories(out_dir);

    for (int i = 0; i < chunks; ++i) {
        size_t start = i * split_bytes;
        size_t len = std::min(split_bytes, comp.size() - start);
        std::vector<uint8_t> chunk(comp.begin() + start, comp.begin() + start + len);
        
        while (std::find(otp.used_pointers_history.begin(), otp.used_pointers_history.end(), otp.ptr_write) != otp.used_pointers_history.end())
            otp.ptr_write = otp.lane_start + ((otp.ptr_write + 1) % otp.lane_size);

        std::vector<uint8_t> cipher = otp.crypt_parallel(chunk, otp.ptr_write, true);
        
        std::ostringstream ss;
        ss << "block_id" << otp.current_i << "_p" << std::setw(6) << std::setfill('0') << i << "_" << otp.ptr_write << ".dat";
        std::string fname = ss.str();

        std::ofstream f_dat(fs::path(out_dir) / fname, std::ios::binary);
        f_dat.write((char*)cipher.data(), cipher.size());

        json meta = {{"ptr", otp.ptr_write}, {"len", len}, {"sender_id", otp.current_i}, {"total_identities", otp.current_n}};
        std::ofstream f_js((fs::path(out_dir) / fname).string() + ".json");
        f_js << meta.dump(4);

        otp.used_pointers_history.push_back(otp.ptr_write);
        otp.ptr_write = otp.lane_start + ((otp.ptr_write + len + 256 + (rand() % 255)) % otp.lane_size);
        AppInterface::progress_bar(i + 1, chunks, "Cifratura");
    }
    otp.save_state();
    std::cout << "\n✅ Operazione completata." << std::endl;
}

// --- Funzione Decode ---
void process_recv(DynamicSeedOTP& otp, std::string in_dir, std::string out_dir) {
    std::vector<std::string> metas;
    for (auto& p : fs::directory_iterator(in_dir)) 
        if (p.path().extension() == ".json") metas.push_back(p.path().string());
    std::sort(metas.begin(), metas.end());

    std::vector<uint8_t> full_comp;
    for (size_t i = 0; i < metas.size(); ++i) {
        std::ifstream f_js(metas[i]);
        json info = json::parse(f_js);
        std::string dat_p = metas[i].substr(0, metas[i].size() - 5);
        std::ifstream f_dat(dat_p, std::ios::binary);
        std::vector<uint8_t> cipher((std::istreambuf_iterator<char>(f_dat)), std::istreambuf_iterator<char>());
        otp.configure_lane(info["sender_id"], info["total_identities"]);
        std::vector<uint8_t> dec = otp.crypt_parallel(cipher, info["ptr"], false);
        full_comp.insert(full_comp.end(), dec.begin(), dec.end());
        AppInterface::progress_bar(i + 1, metas.size(), "Decifratura");
    }

    std::vector<uint8_t> data = zlib_process(full_comp, false);
    size_t pos = 0;
    while (pos < data.size()) {
        uint32_t nl = swap32(*(uint32_t*)&data[pos]); pos += 4;
        std::string name((char*)&data[pos], nl); pos += nl;
        uint64_t cl = swap64(*(uint64_t*)&data[pos]); pos += 8;
        std::vector<uint8_t> content(data.begin() + pos, data.begin() + pos + cl); pos += cl;
        fs::path out_p = fs::path(out_dir) / name;
        fs::create_directories(out_p.parent_path());
        std::ofstream f(out_p, std::ios::binary);
        f.write((char*)content.data(), content.size());
        AppInterface::progress_bar(pos, data.size(), "Estrazione");
    }
    AppInterface::progress_bar(data.size(), data.size(), "Estrazione");
    std::cout << "\n✅ File estratti con successo." << std::endl;
}

int main(int argc, char* argv[]) {
    #ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    #endif

    if (argc < 2 || std::string(argv[1]) == "--h" || std::string(argv[1]) == "help") {
        AppInterface::print_help();
        return 0;
    }

    std::string cmd = argv[1], PAD = "dynamic_shared.dat";

    if (cmd == "newpad") {
        int size = (argc > 2) ? std::stoi(argv[2]) : 10;
        std::ofstream f(PAD, std::ios::binary);
        std::vector<uint8_t> b(1024 * 1024);
        std::random_device rd;
        for (int i = 0; i < size; ++i) {
            for (auto& byte : b) byte = rd() % 256;
            f.write((char*)b.data(), b.size());
            AppInterface::progress_bar(i + 1, size, "Generazione PAD");
        }
        return 0;
    }

    int id = 0, tot = 1, split = 10;
    long long forced_ptr = -1; // Delta: inizializzazione flag ptr

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--id" && i + 1 < argc) id = std::stoi(argv[++i]);
        else if (a == "--total" && i + 1 < argc) tot = std::stoi(argv[++i]);
        else if (a == "--split" && i + 1 < argc) split = std::stoi(argv[++i]);
        else if (a == "--ptr" && i + 1 < argc) forced_ptr = std::stoll(argv[++i]); // Delta: parsing ptr
    }

    try {
        DynamicSeedOTP otp(PAD, id, tot);
		if (cmd == "encode") {
            if (forced_ptr != -1) {
                if (forced_ptr < (long long)otp.lane_start || forced_ptr >= (long long)otp.lane_end) {
                    std::cerr << "\n❌ Errore: Il puntatore " << forced_ptr 
                              << " è fuori dai limiti della tua corsia [" 
                              << otp.lane_start << " - " << (otp.lane_end - 1) << "]." << std::endl;
                    return 1;
                }
                
                std::cout << "⚠️  Puntatore forzato manualmente a: " << forced_ptr << std::endl;
                otp.ptr_write = (size_t)forced_ptr;
            }
            process_send(otp, argv[2], argv[3], split);
        }		
        else if (cmd == "decode") process_recv(otp, argv[2], argv[3]);
        else AppInterface::print_help();
    } catch (const std::exception& e) {
        std::cerr << "\n❌ Errore critico: " << e.what() << std::endl;
    }

    return 0;
}