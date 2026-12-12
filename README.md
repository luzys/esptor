# esptor

Host halaman web statis di jaringan Tor v3 (`.onion`) langsung dari ESP32, tanpa PC/server tambahan.

## Pilihan Firmware & Dukungan Hardware

Semua file `.bin` di **Releases** di-flash pada offset `0x0` (mode DIO, Flash ≥ 4 MB):

| File `.bin` | Chip & Board yang Didukung | LED Status | Teruji di |
|---|---|---|---|
| `flemvium-0x0-esptor-esp32.bin` | **ESP32 klasik** (Xtensa LX6): DevKit V1 (30/38-pin), DevKitC, NodeMCU-32S, LOLIN D32, Wemos ESP32, WROOM-32, WROVER | `GPIO2` (active high) | **ESP32 DevKit V1** |
| `flemvium-0x0-esptor-esp32c3.bin` | **ESP32-C3** (RISC-V, USB Serial/JTAG): ESP32-C3 SuperMini, DevKitM-1, Seeed XIAO ESP32C3, LuatOS CORE-ESP32C3 *(TX power Wi-Fi di-limit 8,5 dBm untuk kestabilan antena keramik)* | `GPIO8` (active low) | **ESP32-C3 SuperMini** |

**Perlu build ulang (beda target chip):**
- ESP32-S3 (`esp32s3`), ESP32-S2 (`esp32s2`), ESP32-C6 (`esp32c6`).

**Tidak didukung:**
- ESP8266 (RAM kurang untuk Tor v3 + TLS)
- Arduino AVR (Uno/Nano/Mega — tanpa Wi-Fi, RAM 2–8 KB)
- RP2040 / Pico W, STM32, nRF52
- Modul ESP32 dengan Flash < 4 MB

## Cara Pakai

Buka `docs/index.html` atau akses langsung di **https://esptor.pages.dev**.

1. **Belum pernah flash firmware:** unduh `.bin` sesuai chip dari **Releases** → masuk menu **Flash firmware (.bin)** → pilih file `.bin`, offset `0x0`, baudrate `115200` → klik **Flash ke ESP32** *(aktifkan "Hapus seluruh flash" untuk flash pertama; matikan saat update firmware agar data tetap utuh)*.
2. **Sudah pernah flash:** langsung pilih **Hubungkan perangkat**.
3. **Tab HTML:** edit atau impor file `.html` (maks. 200 KB) untuk tampilan situs → klik **Upload ke ESP32**.
4. **Tab Onion — Custom Domain *(opsional)*:** impor file `mkp224o` (`hostname`, `public_key_ed25519`, `private_key_ed25519`) atau isi manual → klik **Simpan key**. Jika dikosongkan, ESP32 otomatis membuat domain `.onion` acak.
5. **Tab Onion — Wi-Fi:** klik **Scan sekitar** untuk memilih jaringan 2.4 GHz terdekat beserta kekuatan sinyalnya langsung dari ESP32, atau ketik SSID & password manual → klik **Simpan & reboot**.
6. **Tab Terminal:** pantau log sampai muncul **`[100%] ESPTOR ONLINE: http://....onion`** — alamat `.onion` siap dibuka di Tor Browser / Brave Tor.

## Pola LED

- Kedip cepat (`150 ms`): Wi-Fi / NTP / sinkron konsensus Tor
- Kedip sedang (`500 ms`): bangun Intro circuit & upload HSDir
- Menyala terus: online di Tor (padam `90 ms` tiap ada pengunjung)
- 3× kedip cepat: Wi-Fi putus atau init gagal (auto-reboot)

## Terminal

`status` · `scan_wifi` · `wifi <ssid>|<pass>` · `clear_html` · `clear_key` · `restart` · `reset` · `help`

## Lisensi

Berbasis [Minitor](https://github.com/jpbland1/minitor) (GPL-2.0) dan [wolfssl-expanded-ed25519](https://github.com/jpbland1/wolfssl-expanded-ed25519).
