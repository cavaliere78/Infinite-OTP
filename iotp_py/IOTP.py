import os
import json
import zlib
import hashlib
import argparse
import sys
import random

class DynamicSeedOTP:
    def __init__(self, pad_path, identity_idx=None, num_identities=1, state_path="state_dynamic.json"):
        self.pad_path = pad_path
        self.state_path = state_path
        self.seed_size = 256
        
        if not os.path.exists(self.pad_path):
            raise FileNotFoundError(f"File PAD '{self.pad_path}' non trovato.")
        
        self.total_size = os.path.getsize(self.pad_path)
        self.configure_lane(identity_idx, num_identities)

        self.ptr_write = self._load_state(f"ptr_{self.identity_label}_write", self.write_range[0])
        self.used_pointers_history = set(self._load_state("used_history_global", []))

    def configure_lane(self, identity_idx, num_identities):
        """Configura dinamicamente i limiti della corsia nel PAD."""
        if identity_idx is not None and identity_idx > 0 and num_identities > 1:
            self.lane_size = self.total_size // num_identities
            start_pos = (identity_idx - 1) * self.lane_size
            end_pos = start_pos + self.lane_size if identity_idx < num_identities else self.total_size
            self.write_range = (start_pos, end_pos)
            self.lane_size = end_pos - start_pos 
            self.identity_label = f"id_{identity_idx}"
            self.current_i = identity_idx
            self.current_n = num_identities
        else:
            self.write_range = (0, self.total_size)
            self.lane_size = self.total_size
            self.identity_label = "id_0"
            self.current_i = 0
            self.current_n = 0

    def _load_state(self, key, default):
        if os.path.exists(self.state_path):
            try:
                with open(self.state_path, "r") as f:
                    return json.load(f).get(key, default)
            except: return default
        return default

    def _save_state(self, updates):
        data = {}
        if os.path.exists(self.state_path):
            try:
                with open(self.state_path, "r") as f: data = json.load(f)
            except: pass
        for k, v in updates.items():
            if isinstance(v, set): updates[k] = list(v)
        data.update(updates)
        with open(self.state_path, "w") as f: json.dump(data, f, indent=4)

    def _progress_bar(self, current, total, prefix=''):
        percent = float(current) * 100 / total if total > 0 else 0
        bar_len = 25
        filled_len = int(bar_len * current // total) if total > 0 else 0
        bar = '█' * filled_len + '-' * (bar_len - filled_len)
        sys.stdout.write(f'\r{prefix} |{bar}| {percent:.1f}%')
        sys.stdout.flush()

    def _get_consistent_seed(self, ptr, lane_start, lane_end):
        """Legge 256 byte in modo circolare rispetto alla corsia specificata."""
        with open(self.pad_path, "rb") as f:
            f.seek(ptr)
            bytes_to_end = lane_end - ptr
            if bytes_to_end >= 256: 
                return f.read(256)
            else:
                seed = f.read(bytes_to_end)
                f.seek(lane_start)
                return seed + f.read(256 - bytes_to_end)

    def encrypt_data(self, data):
        length = len(data)
        lane_start, lane_end = self.write_range
        print(f"\n🔑 Generazione chiave per {length / (1024*1024):.2f} MB...")
        seed = self._get_consistent_seed(self.ptr_write, lane_start, lane_end)
        
        k = bytearray()
        counter = 0
        while len(k) < length:
            k.extend(hashlib.sha512(seed + counter.to_bytes(4, 'big')).digest())
            counter += 1
        k = k[:length]
        
        print(f"🔒 Cifratura in corso...")
        cipher = bytearray(length)
        chunk_upd = max(1024 * 512, length // 100)
        for i in range(length):
            cipher[i] = ((data[i] + k[i]) % 256) ^ k[i]
            if i % chunk_upd == 0: self._progress_bar(i + 1, length, prefix='Cifratura:')
        self._progress_bar(length, length, prefix='Cifratura:')
        
        info = {
            "ptr": self.ptr_write, 
            "len": length, 
            "sender_id": self.current_i,
            "total_identities": self.current_n
        }
        
        self.used_pointers_history.add(self.ptr_write)
        jitter = random.randint(1, 255)
        self.ptr_write = lane_start + ((self.ptr_write + length + 256 + jitter - lane_start) % self.lane_size)
        self._save_state({f"ptr_{self.identity_label}_write": self.ptr_write, "used_history_global": self.used_pointers_history})
        return bytes(cipher), info

    def decrypt_data(self, cipher, ptr, length, sender_id, total_n):
        # Riconfigura la corsia basandosi sui metadati del blocco
        self.configure_lane(sender_id, total_n)
        lane_start, lane_end = self.write_range
        
        print(f"\n🔑 Derivazione chiave (ID:{sender_id} N:{total_n}) dal puntatore {ptr}...")
        seed = self._get_consistent_seed(ptr, lane_start, lane_end)
        
        k = bytearray()
        counter = 0
        while len(k) < length:
            k.extend(hashlib.sha512(seed + counter.to_bytes(4, 'big')).digest())
            counter += 1
        k = k[:length]

        print(f"🔓 Decifratura in corso...")
        plain = bytearray(length)
        chunk_upd = max(1024 * 512, length // 100)
        for i in range(length):
            plain[i] = ((cipher[i] ^ k[i]) - k[i] + 256) % 256
            if i % chunk_upd == 0: self._progress_bar(i + 1, length, prefix='Decifratura:')
        self._progress_bar(length, length, prefix='Decifratura:')
        
        self.used_pointers_history.add(ptr)
        self._save_state({"used_history_global": self.used_pointers_history})
        return bytes(plain)

def process_send(otp, input_dir, output_dir, split_mb):
    if not os.path.isdir(input_dir):
        print(f"❌ Errore: {input_dir} non è una cartella."); return
    
    all_files = []
    for root, _, files in os.walk(input_dir):
        for file in files:
            f_path = os.path.join(root, file)
            all_files.append((f_path, os.path.relpath(f_path, input_dir)))

    if not all_files:
        print("⚠️ Nessun file trovato."); return

    print(f"\n--- MODALITÀ INVIO ({otp.identity_label.upper()}) ---")
    print(f"Puntatore attuale: {otp.ptr_write}")
    if input("Vuoi modificare il puntatore manualmente? (s/n): ").lower() == 's':
        otp.ptr_write = int(input(f"Nuovo valore ({otp.write_range[0]}-{otp.write_range[1]-1}): "))

    print(f"\n📦 Aggregazione di {len(all_files)} file...")
    raw_data = bytearray()
    for idx, (f_path, rel_path) in enumerate(all_files):
        with open(f_path, "rb") as f:
            name_b = rel_path.encode(); content = f.read()
            raw_data.extend(len(name_b).to_bytes(4, 'big') + name_b + len(content).to_bytes(8, 'big') + content)
        otp._progress_bar(idx + 1, len(all_files), prefix='Aggregazione:')

    print(f"\n\n🗜️ Compressione in corso (zlib)...")
    compressor = zlib.compressobj(level=6)
    compressed = bytearray()
    chunk_size = 1024 * 1024 
    total_raw = len(raw_data)
    for i in range(0, total_raw, chunk_size):
        chunk = raw_data[i:i+chunk_size]
        compressed.extend(compressor.compress(chunk))
        otp._progress_bar(min(i + chunk_size, total_raw), total_raw, prefix='Compressione:')
    compressed.extend(compressor.flush())
    otp._progress_bar(total_raw, total_raw, prefix='Compressione:')
    
    total_comp_size = len(compressed)
    print(f"\n📊 Rapporto: {total_comp_size/total_raw*100:.1f}% ({total_comp_size} bytes)")

    split_bytes = split_mb * 1024 * 1024
    num_chunks = (total_comp_size + split_bytes - 1) // split_bytes
    if not os.path.exists(output_dir): os.makedirs(output_dir)

    for i in range(num_chunks):
        chunk_data = compressed[i*split_bytes : min((i+1)*split_bytes, total_comp_size)]
        
        while otp.ptr_write in otp.used_pointers_history:
            otp.ptr_write = otp.write_range[0] + ((otp.ptr_write + random.randint(1, 255) - otp.write_range[0]) % otp.lane_size)
        
        print(f"\n--- Blocco {i+1}/{num_chunks} ---")
        cipher, info = otp.encrypt_data(chunk_data)
        
        # Nome file con padding p00000
        base_name = f"block_id{info['sender_id']}_n{info['total_identities']}_p{i:05d}_{info['ptr']}.dat"
        out_file = os.path.join(output_dir, base_name)
        
        with open(out_file, "wb") as f: f.write(cipher)
        with open(out_file + ".json", "w") as f: json.dump(info, f, indent=4)

def process_recv(otp, input_dir, output_dir):
    metas = sorted([f for f in os.listdir(input_dir) if f.endswith(".dat.json")])
    if not metas: print("⚠️ Nessun file trovato."); return

    full_comp = bytearray()
    for idx, m in enumerate(metas):
        print(f"\n--- Blocco {idx+1}/{len(metas)} ---")
        with open(os.path.join(input_dir, m), "r") as f: info = json.load(f)
        dat_path = os.path.join(input_dir, m.replace(".json", ""))
        with open(dat_path, "rb") as f: cipher = f.read()
        
        # Usa i parametri i ed n contenuti nel JSON del blocco
        decrypted = otp.decrypt_data(
            cipher, 
            info['ptr'], 
            info['len'], 
            info.get('sender_id', 0), 
            info.get('total_identities', 0)
        )
        full_comp.extend(decrypted)

    print("\n\n📉 Decompressione in corso...")
    try:
        decompressor = zlib.decompressobj()
        data = bytearray()
        total_c = len(full_comp)
        for i in range(0, total_c, 1024*1024):
            data.extend(decompressor.decompress(full_comp[i:i+1024*1024]))
            otp._progress_bar(min(i + 1024*1024, total_c), total_c, prefix='Decompressione:')
        data.extend(decompressor.flush())
    except: print("\n❌ Errore decompressione."); return

    print("\n\n💾 Estrazione file...")
    pos = 0; ext_count = 0; num_f = 0; temp_p = 0
    while temp_p < len(data):
        l = int.from_bytes(data[temp_p:temp_p+4], 'big'); temp_p += 4 + l
        l = int.from_bytes(data[temp_p:temp_p+8], 'big'); temp_p += 8 + l
        num_f += 1

    if not os.path.exists(output_dir): os.makedirs(output_dir)
    while pos < len(data):
        nl = int.from_bytes(data[pos:pos+4], 'big'); pos += 4
        rel_p = data[pos:pos+nl].decode(); pos += nl
        fl = int.from_bytes(data[pos:pos+8], 'big'); pos += 8
        content = data[pos:pos+fl]; pos += fl
        f_path = os.path.join(output_dir, rel_p)
        os.makedirs(os.path.dirname(f_path), exist_ok=True)
        with open(f_path, "wb") as f: f.write(content)
        ext_count += 1
        otp._progress_bar(ext_count, num_f, prefix='Unzip:')
    print("\n✅ Completato.")

def main():
    parser = argparse.ArgumentParser(description="🛡️ Dynamic Seed OTP - Updated Version")
    parser.add_argument("-i", "--identity", type=int, help="ID mittente")
    parser.add_argument("-n", "--total", type=int, help="Totale identità")
    sub = parser.add_subparsers(dest="command")
    
    enc = sub.add_parser("encode")
    enc.add_argument("input")
    enc.add_argument("output")
    enc.add_argument("--split", type=int, default=10)
    
    dec = sub.add_parser("decode")
    dec.add_argument("input")
    dec.add_argument("output")
    
    new = sub.add_parser("newpad")
    new.add_argument("-s", "--size", type=int, default=1)
    
    args = parser.parse_args()
    PAD_FILE = "dynamic_shared.dat"

    if args.command == "newpad":
        with open(PAD_FILE, "wb") as f: f.write(os.urandom(args.size * 1024 * 1024))
        if os.path.exists("state_dynamic.json"): os.remove("state_dynamic.json")
        print("✅ PAD generato."); return

    if not args.command: return
    
    # Inizializzazione OTP: i ed n sono usati in encode, in decode vengono sovrascritti dai metadati dei blocchi
    otp = DynamicSeedOTP(PAD_FILE, args.identity, args.total or 1)
    
    if args.command == "encode": 
        process_send(otp, args.input, args.output, args.split)
    elif args.command == "decode": 
        process_recv(otp, args.input, args.output)

if __name__ == "__main__": 
    main()