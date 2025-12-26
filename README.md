# Implementasi Enkripsi-Dekripsi DES

## Deskripsi Program

Program ini adalah implementasi algoritma enkripsi dan dekripsi Data Encryption Standard (DES) dalam bahasa pemrograman Python. Program ini mendukung dua mode operasi utama: Electronic Codebook (ECB) dan Cipher Block Chaining (CBC). Program ini dirancang untuk menguji performa algoritma DES serta sebagai proyek UAS mata kuliah Kriptografi CR001.

## Fungsi Program

- **Enkripsi Teks**: Mengubah teks biasa (plaintext) menjadi teks terenkripsi (ciphertext) menggunakan algoritma DES
- **Dekripsi Teks**: Mengubah teks terenkripsi kembali menjadi teks asli
- **Pengujian Performa**: Menjalankan pengujian berulang untuk mengukur waktu eksekusi dan statistik performa
- **Dukungan Mode**: ECB dan CBC dengan Initialization Vector (IV) untuk mode CBC
- **Validasi Input**: Otomatis menangani padding kunci dan teks

## Persyaratan Sistem

- **Python**: Versi 3.10.12 atau lebih baru
- **Library Dependencies**:
  - `pycryptodome`: Untuk implementasi algoritma DES
  - `matplotlib`: Untuk visualisasi (jika diperlukan)
  - `numpy`: Untuk komputasi numerik

## Instalasi

1. Pastikan Python 3.10.12 terinstall di sistem.
2. Install dependencies dengan perintah:
   ```bash
   pip install -r requirements.txt
   ```

## Cara Penggunaan

Jalankan program dengan perintah:

```bash
python main.py
```