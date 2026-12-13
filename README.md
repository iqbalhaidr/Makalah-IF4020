# Implementasi JWT Pasca-Kuantum dengan ML-DSA dan SLH-DSA untuk Autentikasi Web 

Implementasi JSON Web Token (JWT) berbasis kriptografi pasca-kuantum (Post-Quantum Cryptography) menggunakan standar tanda tangan digital NIST ML-DSA (FIPS 204) dan SLH-DSA (FIPS 205) untuk autentikasi web berbasis FastAPI. Proyek ini mencakup modul pembuatan serta verifikasi token, simulasi endpoint autentikasi, dan skrip pengujian untuk mengevaluasi fungsionalitas, performa, ukuran artefak, serta uji load tanda tangan digital pasca-kuantum dibandingkan algoritma klasik seperti RSA dan ECDSA.


## Menjalankan
### Setup
```bash
python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt

cd src/
uvicorn server:app --port 8000
```

### HTTP Request
```bash
curl -X POST "http://127.0.0.1:8000/login?alg=ML-DSA-44"
curl -H "Authorization: Bearer <TOKEN>" "http://127.0.0.1:8000/protected?alg=ML-DSA-44"
```

### Benchmark

```bash
python3 src/benchmark.py
```
