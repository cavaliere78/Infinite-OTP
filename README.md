# Infinite OTP (IOTP) 🛡️

Infinite OTP (IOTP) is a file encryption system based on **One-Time Pad (OTP)** principles with a **Dynamic Seed** approach. It utilizes a shared entropy file (PAD) to generate secure, non-repeating encryption keys.

The project provides two compatible implementations:
- **Python Version**: Flexible and easy to use (`iotp_py`).
- **C++ Version**: Performance-optimized with multi-threading support via OpenMP (`iotp_C`).

---

## 🚀 Key Features

- **OTP-based Security**: Uses a PAD file (`dynamic_shared.dat`) as a source of pure entropy.
- **Dynamic Seeding**: Each data block is encrypted with a unique key derived from a seed extracted from the PAD using SHA-512.
- **Multi-User Support (Lanes)**: The PAD can be divided into logical "lanes," allowing multiple users to encrypt data concurrently without pointer collisions.
- **Integrated Compression**: Uses `zlib` to reduce data size before encryption.
- **File Aggregation**: Allows encrypting entire folders while maintaining the original file structure.
- **Block Splitting**: Supports splitting the output into fixed-size files.

---

## 🛠️ Requirements

### Python Version (`iotp_py`)
- Python 3.x
- Standard libraries: `os`, `json`, `zlib`, `hashlib`, `argparse`

### C++ Version (`iotp_C`)
- C++ Compiler (GCC, Clang, MSVC)
- Libraries:
  - `zlib`
  - `OpenSSL` (for SHA-512)
  - `nlohmann/json` (for state management)
  - `OpenMP` (for parallel encryption)

---

## 📖 User Guide

### 1. Generating the PAD
Before starting, a shared PAD file must be generated and distributed between the sender and receiver.

**Python:**
```bash
python iotp_py/IOTP.py newpad --size 100
```
**C++:**
```bash
./iotp_C/iotp newpad 100
```
*(Creates a 100MB `dynamic_shared.dat` file)*

### 2. Encryption (Encode)
To aggregate, compress, and encrypt a folder:

**Python:**
```bash
python iotp_py/IOTP.py -i 1 -n 2 encode ./my_photos ./encrypted_output --split 10
```
**C++:**
```bash
./iotp_C/iotp encode ./my_photos ./encrypted_output --id 1 --total 2 --split 10
```

- `--id` / `-i`: Your unique user ID (e.g., 1).
- `--total` / `-n`: Total number of users sharing the PAD (e.g., 2).
- `--split`: Maximum size of each output block in MB.

### 3. Decryption (Decode)
To decrypt and restore the original files:

**Python:**
```bash
python iotp_py/IOTP.py decode ./encrypted_output ./restored_files
```
**C++:**
```bash
./iotp_C/iotp decode ./encrypted_output ./restored_files
```

---

## 📂 Project Structure

```text
IOTP/
├── iotp_py/
│   └── IOTP.py          # Python Implementation
├── iotp_C/
│   ├── iotp.cpp         # C++ Source
│   └── iotp.exe         # Executable (Windows)
└── README.md            # This guide
```

---

## 🛡️ Security Notes
- The `dynamic_shared.dat` file must be exchanged through a secure "out-of-band" channel.
- If the PAD is compromised, the security of the system is compromised.
- Never reuse the same segment of the PAD (the software automatically manages pointers via `state_dynamic.json`).
- Ensure `state_dynamic.json` is protected or synchronized if you switch devices.

---

## 🤝 Contributing
Pull requests are welcome. For major changes, please open an issue first to discuss what you would like to change.
