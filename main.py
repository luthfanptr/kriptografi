"""
DES Encryption/Decryption Implementation
"""

import time
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
import base64
import statistics

class DESEncryptor:
    def __init__(self, mode='CBC'):
        """
        Inisialisasi dengan mode operasi
        :param mode: 'CBC' atau 'ECB'
        """
        self.mode = mode
        self.results = []
    
    def validate_key(self, key):
        """Validasi kunci DES (harus 8 bytes)"""
        if isinstance(key, str):
            key = key.encode('utf-8')
        if len(key) != 8:
            # Padding atau trimming kunci
            if len(key) < 8:
                key = key.ljust(8, b'0')
            else:
                key = key[:8]
        return key
    
    "Proses Enkripsi"
    def encrypt(self, plaintext, key, iv=None):
        """
        Enkripsi teks dengan DES
        :param plaintext: Teks yang akan dienkripsi
        :param key: Kunci (8 karakter/bytes)
        :param iv: Initialization Vector (untuk CBC)
        :return: Ciphertext dalam base64
        """
        try:
            start_time = time.time()
            
            # Validasi dan konversi input
            key = self.validate_key(key)
            
            if isinstance(plaintext, str):
                plaintext = plaintext.encode('utf-8')
            
            # Buat IV jika tidak ada (untuk CBC)
            if self.mode == 'CBC' and iv is None:
                iv = b'12345678'  # Default IV
            elif self.mode == 'CBC':
                iv = self.validate_key(iv)
            
            # Buat cipher object berdasarkan mode
            if self.mode == 'ECB':
                cipher = DES.new(key, DES.MODE_ECB)
            else:  # CBC
                cipher = DES.new(key, DES.MODE_CBC, iv)
            
            # Padding plaintext dan enkripsi
            padded_text = pad(plaintext, DES.block_size)
            ciphertext = cipher.encrypt(padded_text)
            
            # Encode ke base64 untuk kemudahan penyimpanan
            encrypted_text = base64.b64encode(ciphertext).decode('utf-8')
            
            end_time = time.time()
            execution_time = (end_time - start_time) * 1000  # dalam milidetik
            
            return encrypted_text, execution_time
            
        except Exception as e:
            print(f"Error during encryption: {str(e)}")
            return None, 0
    
    "Proses dekripsi"
    def decrypt(self, ciphertext, key, iv=None):
        """
        Dekripsi teks dengan DES
        :param ciphertext: Ciphertext dalam base64
        :param key: Kunci (8 karakter/bytes)
        :param iv: Initialization Vector (untuk CBC)
        :return: Plaintext asli
        """
        try:
            start_time = time.time()
            
            # Validasi dan konversi input
            key = self.validate_key(key)
            
            if isinstance(ciphertext, str):
                ciphertext = base64.b64decode(ciphertext)
            
            # Buat IV jika tidak ada (untuk CBC)
            if self.mode == 'CBC' and iv is None:
                iv = b'12345678'  # Default IV
            elif self.mode == 'CBC':
                iv = self.validate_key(iv)
            
            # Buat cipher object berdasarkan mode
            if self.mode == 'ECB':
                cipher = DES.new(key, DES.MODE_ECB)
            else:  # CBC
                cipher = DES.new(key, DES.MODE_CBC, iv)
            
            # Dekripsi dan unpadding
            decrypted_padded = cipher.decrypt(ciphertext)
            decrypted_text = unpad(decrypted_padded, DES.block_size).decode('utf-8')
            
            end_time = time.time()
            execution_time = (end_time - start_time) * 1000  # dalam milidetik
            
            return decrypted_text, execution_time
            
        except Exception as e:
            print(f"Error during decryption: {str(e)}")
            return None, 0
    
    def run_test(self, plaintext, key, iv=None, iterations=10):
        """
        Jalankan pengujian berulang
        :param plaintext: Teks yang akan dienkripsi
        :param key: Kunci DES
        :param iv: Initialization Vector
        :param iterations: Jumlah pengujian
        """
        print(f"\n{'='*50}")
        print(f"MODE: {self.mode}")
        print(f"Plaintext: {plaintext}")
        print(f"Key: {key}")
        print(f"Iterations: {iterations}")
        print(f"{'='*50}")
        
        self.results = []
        
        for i in range(iterations):
            # Enkripsi
            encrypted, enc_time = self.encrypt(plaintext, key, iv)
            
            # Dekripsi
            decrypted, dec_time = self.decrypt(encrypted, key, iv)
            
            # Simpan hasil
            result = {
                'iteration': i + 1,
                'plaintext': plaintext,
                'ciphertext': encrypted,
                'decrypted': decrypted,
                'encryption_time': enc_time,
                'decryption_time': dec_time,
                'ciphertext_size': len(encrypted) if encrypted else 0
            }
            
            self.results.append(result)
            
            # Tampilkan progress
            print(f"\nIteration {i + 1}:")
            print(f"  Ciphertext: {encrypted[:50]}..." if encrypted and len(encrypted) > 50 else f"  Ciphertext: {encrypted}")
            print(f"  Encryption Time: {enc_time:.4f} ms")
            print(f"  Decryption Time: {dec_time:.4f} ms")
            print(f"  Ciphertext Size: {result['ciphertext_size']} bytes")
        
        # Tampilkan statistik
        self.display_statistics()
    
    def display_statistics(self):
        """Tampilkan statistik hasil pengujian"""
        if not self.results:
            return
        
        enc_times = [r['encryption_time'] for r in self.results]
        dec_times = [r['decryption_time'] for r in self.results]
        sizes = [r['ciphertext_size'] for r in self.results]
        
        print(f"\n{'='*50}")
        print("STATISTIK PENGUJIAN")
        print(f"{'='*50}")
        print(f"Jumlah Pengujian: {len(self.results)}")
        print(f"\nWaktu Enkripsi:")
        print(f"  Rata-rata: {statistics.mean(enc_times):.4f} ms")
        print(f"  Tercepat: {min(enc_times):.4f} ms")
        print(f"  Terlama: {max(enc_times):.4f} ms")
        print(f"\nWaktu Dekripsi:")
        print(f"  Rata-rata: {statistics.mean(dec_times):.4f} ms")
        print(f"  Tercepat: {min(dec_times):.4f} ms")
        print(f"  Terlama: {max(dec_times):.4f} ms")
        print(f"\nUkuran Ciphertext:")
        print(f"  Rata-rata: {statistics.mean(sizes):.2f} bytes")
        print(f"  Minimal: {min(sizes)} bytes")
        print(f"  Maksimal: {max(sizes)} bytes")
        print(f"{'='*50}")

def main():
    """Fungsi utama untuk menjalankan program"""
    print("IMPLEMENTASI ENKRIPSI-DEKRIPSI DES")
    print("="*50)
    
    # Pilihan operasi
    print("\nPilih Operasi:")
    print("1. Enkripsi")
    print("2. Dekripsi")
    
    operation_choice = input("Pilihan (1/2): ").strip()
    
    # Pilihan mode
    print("\nPilih Mode Operasi:")
    print("1. ECB (Electronic Codebook)")
    print("2. CBC (Cipher Block Chaining)")
    
    mode_choice = input("Pilihan (1/2): ").strip()
    mode = 'ECB' if mode_choice == '1' else 'CBC'
    
    # Buat objek encryptor
    encryptor = DESEncryptor(mode=mode)
    
    if operation_choice == '1':
        # Enkripsi
        print("\n" + "="*50)
        print("MODE ENKRIPSI")
        print("="*50)
        plaintext = input("Masukkan plaintext: ").strip()
        key = input("Masukkan kunci (8 karakter): ").strip()
        
        iv = None
        if mode == 'CBC':
            iv = input("Masukkan IV (8 karakter, kosongkan untuk default): ").strip()
            if not iv:
                iv = None
        
        # Jalankan pengujian enkripsi
        iterations = 10
        encryptor.run_test(plaintext, key, iv, iterations)
        
        # Tampilkan contoh enkripsi-dekripsi single run
        print("\n" + "="*50)
        print("CONTOH SINGLE RUN")
        print("="*50)
        
        encrypted, enc_time = encryptor.encrypt(plaintext, key, iv)
        decrypted, dec_time = encryptor.decrypt(encrypted, key, iv)
        
        print(f"Plaintext: {plaintext}")
        print(f"Key: {key}")
        print(f"Ciphertext (base64): {encrypted}")
        print(f"Decrypted Text: {decrypted}")
        print(f"Encryption Time: {enc_time:.4f} ms")
        print(f"Decryption Time: {dec_time:.4f} ms")
        
        # Verifikasi
        if decrypted == plaintext:
            print("\nVERIFIKASI BERHASIL: Plaintext == Decrypted Text")
        else:
            print("\nVERIFIKASI GAGAL: Plaintext != Decrypted Text")
    
    elif operation_choice == '2':
        # Dekripsi
        print("\n" + "="*50)
        print("MODE DEKRIPSI")
        print("="*50)
        ciphertext = input("Masukkan ciphertext (base64): ").strip()
        key = input("Masukkan kunci (8 karakter): ").strip()
        
        iv = None
        if mode == 'CBC':
            iv = input("Masukkan IV (8 karakter, kosongkan untuk default): ").strip()
            if not iv:
                iv = None
        
        # Lakukan dekripsi
        decrypted, dec_time = encryptor.decrypt(ciphertext, key, iv)
        
        print("\n" + "="*50)
        print("HASIL DEKRIPSI")
        print("="*50)
        print(f"Ciphertext (base64): {ciphertext}")
        print(f"Key: {key}")
        print(f"Plaintext: {decrypted}")
        print(f"Decryption Time: {dec_time:.4f} ms")
        
        if decrypted:
            print("\nDEKRIPSI BERHASIL")
        else:
            print("\nDEKRIPSI GAGAL")
    
    else:
        print("Pilihan tidak valid!")

if __name__ == "__main__":
    main()