# secure-login-web

Aplikasi login minimal tanpa dependensi eksternal menggunakan Node.js (`node:http`, `node:crypto`, `node:sqlite`), HTML, CSS, dan JavaScript native.

## Fitur Keamanan

- Password di-hash dengan `scrypt` + salt acak 16-byte per user dan diverifikasi memakai `timingSafeEqual`.
- Sesi menggunakan token acak 32-byte yang disimpan sebagai hash SHA-256 di SQLite.
- Cookie sesi memakai `HttpOnly`, `SameSite=Lax`, serta `Secure` saat `COOKIE_SECURE=true`.
- Zero `localStorage` untuk kredensial maupun token sesi.
- Query SQL terparameterisasi, validasi input ketat, pembatasan ukuran payload, dan rate limiting per IP pada `/api/login` dan `/api/register`.
- Security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
- File `.env` diabaikan oleh `.gitignore`; repositori hanya menyertakan `.env.example`.

## Diagram Alur Autentikasi

```mermaid
flowchart TD
    A[User di Browser] --> B{Pilih Aksi}
    B -->|Daftar| C[POST /api/register]
    B -->|Masuk| D[POST /api/login]
    B -->|Cek Sesi| E[GET /api/me]
    B -->|Keluar| F[POST /api/logout]

    C --> G{Rate Limit & Validasi}
    D --> G
    G -->|Gagal| H[Return 400 / 429]
    G -->|Valid - Daftar| I[Hash Password scrypt + Salt]
    I --> J[Simpan ke SQLite]
    G -->|Valid - Masuk| K[Ambil Hash & Verifikasi timingSafeEqual]
    K -->|Salah| L[Return 401]
    K -->|Benar| M[Buat Token Acak 32-byte]
    J --> M

    M --> N[Simpan SHA-256 Token di Tabel sessions]
    N --> O[Set Cookie HttpOnly SameSite=Lax]
    O --> P[Browser Tampilkan Sesi Aktif]

    E --> Q{Hash Cookie Valid & Belum Kedaluwarsa?}
    Q -->|Tidak| L
    Q -->|Ya| P

    F --> R[Hapus Sesi di SQLite & Kosongkan Cookie]
    R --> A
```

## Menjalankan Lokal

1. Salin template environment (bila belum ada `.env`):
   ```bash
   cp .env.example .env
   ```
2. Jalankan server:
   ```bash
   npm start
   ```
3. Jalankan tes:
   ```bash
   npm test
   ```

Buka `http://localhost:3000`.

## Variabel Environment

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `PORT` | `3000` | Port HTTP server |
| `DB_PATH` | `./auth.db` | Lokasi file database SQLite |
| `SESSION_TTL_HOURS` | `24` | Masa berlaku sesi (jam) |
| `COOKIE_SECURE` | `false` | Set `true` di belakang HTTPS produksi |
