#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <unistd.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "esp_spiffs.h"
#include "driver/uart.h"
#include "driver/gpio.h"
#if CONFIG_IDF_TARGET_ESP32C3
#include "driver/usb_serial_jtag.h"
#include "esp_vfs_usb_serial_jtag.h"
#endif

#if __has_include("esp_netif_sntp.h")
    #include "esp_netif_sntp.h"
#else
    #include "esp_sntp.h"
#endif

#include "minitor.h"
#include "esp_timer.h"
#include "minitor_service.h"
#include "wolfssl/wolfcrypt/ed25519.h"
#include "wolfssl/wolfcrypt/sha512.h"
#include "wolfssl/wolfcrypt/sha3.h"

#if CONFIG_IDF_TARGET_ESP32C3
#define STATUS_LED_GPIO         GPIO_NUM_8
#define LED_ON                  0
#define LED_OFF                 1
#else
#define STATUS_LED_GPIO         GPIO_NUM_2
#define LED_ON                  1
#define LED_OFF                 0
#endif
#define CUSTOM_HTML_PATH        "/spiffs/index.html"
#define CUSTOM_HTML_TMP_PATH    "/spiffs/index.tmp"
#define CUSTOM_HTML_MAX_BYTES   204800  /* 200 KB safe Tor initial stream window */
#define WATCHDOG_REBOOT_SECS    (12 * 3600) /* clean maintenance reboot every 12h */

static const char *TAG = "ESPTOR";
static EventGroupHandle_t wifi_event_group;
static const int CONNECTED_BIT = BIT0;
static const int FAIL_BIT      = BIT1;

static char g_active_onion_addr[100] = "Menunggu Tor...";
static volatile bool g_tor_service_ready = false;
static volatile bool g_tor_init_failed = false;
static volatile bool g_wifi_setup_done = false;
static volatile bool g_wifi_connected = false;
static volatile bool g_wifi_started = false;
static volatile bool g_wifi_scan_only = false;
static volatile bool g_serial_transfer_busy = false;

extern volatile int g_tor_guard_live;
extern volatile int g_tor_intro_live;
extern volatile int g_tor_hsdir_sent;
extern volatile int g_tor_hsdir_total;
extern volatile int g_tor_hsdir_failed;

extern const char index_html_start[] asm("_binary_index_html_start");
extern const char index_html_end[]   asm("_binary_index_html_end");

static size_t get_embedded_index_html_len(void) {
    size_t len = (size_t)(index_html_end - index_html_start);
    if (len > 0 && index_html_start[len - 1] == '\0') {
        len--;
    }
    return len;
}

static size_t get_active_html_len(bool *is_custom) {
    struct stat st;
    if (stat(CUSTOM_HTML_PATH, &st) == 0 && st.st_size > 0) {
        if (is_custom) *is_custom = true;
        return (size_t)st.st_size;
    }
    if (is_custom) *is_custom = false;
    return get_embedded_index_html_len();
}

static void format_tor_progress(char *out, size_t out_sz, int *out_pct) {
    if (g_tor_service_ready) {
        int tot = (g_tor_hsdir_total > 0) ? g_tor_hsdir_total : 16;
        *out_pct = 100;
        snprintf(out, out_sz, "SIAP ONLINE (%d/%d HSDir OK)", g_tor_hsdir_sent, tot);
    } else if (g_tor_init_failed) {
        *out_pct = 0;
        snprintf(out, out_sz, "ERROR init Tor (auto-reboot)");
    } else if (!g_wifi_connected) {
        *out_pct = 5;
        snprintf(out, out_sz, "Menghubungkan Wi-Fi");
    } else if (!g_tor_guard_live) {
        *out_pct = 15;
        snprintf(out, out_sz, "Sinkron konsensus & handshake Guard Tor");
    } else if (g_tor_intro_live < 3) {
        int intro = g_tor_intro_live;
        if (intro < 0) intro = 0;
        if (intro > 3) intro = 3;
        *out_pct = 25 + intro * 10;
        snprintf(out, out_sz, "Membangun Intro Circuit (%d/3)", intro);
    } else {
        int tot = (g_tor_hsdir_total > 0) ? g_tor_hsdir_total : 16;
        int sent = g_tor_hsdir_sent;
        if (sent < 0) sent = 0;
        if (sent > tot) sent = tot;
        *out_pct = 55 + (sent * 44) / tot;
        snprintf(out, out_sz, "Upload descriptor ke Tor HSDir (%d/%d)", sent, tot);
    }
}

/* ====================================================================
   1. LED STATUS (GPIO2) + 24/7 HEALTH WATCHDOG
   ==================================================================== */
static void status_watchdog_task(void *pvParameters) {
    (void)pvParameters;
    gpio_config_t io = {
        .pin_bit_mask = (1ULL << STATUS_LED_GPIO),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE
    };
    gpio_config(&io);
    gpio_set_level(STATUS_LED_GPIO, LED_OFF);

    uint32_t last_hits = 0;
    uint32_t uptime_ticks = 0;
    uint32_t wifi_down_secs = 0;
    uint32_t guard_down_secs = 0;
    uint32_t low_heap_secs = 0;
    int64_t last_sec_check = esp_timer_get_time();

    while (1) {
        /* 1. LED Pattern */
        if (g_tor_init_failed || (g_wifi_setup_done && !g_wifi_connected)) {
            /* 3 rapid error blinks + pause */
            for (int i = 0; i < 3; i++) {
                gpio_set_level(STATUS_LED_GPIO, LED_ON);
                vTaskDelay(pdMS_TO_TICKS(80));
                gpio_set_level(STATUS_LED_GPIO, LED_OFF);
                vTaskDelay(pdMS_TO_TICKS(80));
            }
            vTaskDelay(pdMS_TO_TICKS(600));
        } else if (g_tor_service_ready) {
            /* Solid ON; brief OFF-blip whenever a Tor visitor hits the page */
            uint32_t cur_hits = g_tor_visitor_hits;
            if (cur_hits != last_hits) {
                last_hits = cur_hits;
                gpio_set_level(STATUS_LED_GPIO, LED_OFF);
                vTaskDelay(pdMS_TO_TICKS(90));
                gpio_set_level(STATUS_LED_GPIO, LED_ON);
                vTaskDelay(pdMS_TO_TICKS(110));
            } else {
                gpio_set_level(STATUS_LED_GPIO, LED_ON);
                vTaskDelay(pdMS_TO_TICKS(200));
            }
        } else if (g_tor_guard_live) {
            /* Medium blink (500ms): building Intro circuits & uploading HSDir */
            gpio_set_level(STATUS_LED_GPIO, LED_ON);
            vTaskDelay(pdMS_TO_TICKS(500));
            gpio_set_level(STATUS_LED_GPIO, LED_OFF);
            vTaskDelay(pdMS_TO_TICKS(500));
        } else {
            /* Fast blink (150ms): Wi-Fi / NTP / consensus sync */
            gpio_set_level(STATUS_LED_GPIO, LED_ON);
            vTaskDelay(pdMS_TO_TICKS(150));
            gpio_set_level(STATUS_LED_GPIO, LED_OFF);
            vTaskDelay(pdMS_TO_TICKS(150));
        }

        /* 2. 24/7 Health Watchdog (once per second, paused during USB upload) */
        int64_t now_us = esp_timer_get_time();
        if (now_us - last_sec_check >= 1000000) {
            uint32_t elapsed = (uint32_t)((now_us - last_sec_check) / 1000000);
            last_sec_check = now_us;
            uptime_ticks += elapsed;

            if (g_serial_transfer_busy) continue;

            if (g_tor_init_failed && uptime_ticks > 30) {
                ESP_LOGW(TAG, "[WDT] Tor init gagal, reboot otomatis...");
                esp_restart();
            }

            if (g_wifi_setup_done) {
                if (!g_wifi_connected) {
                    wifi_down_secs += elapsed;
                    if (wifi_down_secs >= 180) {
                        ESP_LOGW(TAG, "[WDT] Wi-Fi putus >180s, reboot otomatis...");
                        esp_restart();
                    }
                } else {
                    wifi_down_secs = 0;
                }
            }

            if (g_tor_service_ready) {
                if (!g_tor_guard_live) {
                    guard_down_secs += elapsed;
                    if (guard_down_secs >= 300) {
                        ESP_LOGW(TAG, "[WDT] Guard Tor putus >300s, reboot otomatis...");
                        esp_restart();
                    }
                } else {
                    guard_down_secs = 0;
                }
            }

            if (esp_get_free_heap_size() < 32768) {
                low_heap_secs += elapsed;
                if (low_heap_secs >= 30) {
                    ESP_LOGW(TAG, "[WDT] Heap kritis (<32KB) >30s, reboot otomatis...");
                    esp_restart();
                }
            } else {
                low_heap_secs = 0;
            }

            if (uptime_ticks >= WATCHDOG_REBOOT_SECS) {
                ESP_LOGI(TAG, "[WDT] Scheduled clean reboot 12-jam untuk menjaga stabilitas 24/7.");
                vTaskDelay(pdMS_TO_TICKS(200));
                esp_restart();
            }
        }
    }
}

/* ====================================================================
   2. UART SERIAL + DECODERS (HEX & BASE64)
   ==================================================================== */
static void uart_init_input(void) {
#if CONFIG_IDF_TARGET_ESP32C3
    usb_serial_jtag_driver_config_t usb_cfg = {
        .rx_buffer_size = 2048,
        .tx_buffer_size = 2048,
    };
    if (usb_serial_jtag_driver_install(&usb_cfg) == ESP_OK) {
        esp_vfs_usb_serial_jtag_use_driver();
    }
#else
    if (!uart_is_driver_installed(UART_NUM_0)) {
        uart_config_t uart_config = {
            .baud_rate = 115200,
            .data_bits = UART_DATA_8_BITS,
            .parity    = UART_PARITY_DISABLE,
            .stop_bits = UART_STOP_BITS_1,
            .flow_ctrl = UART_HW_FLOWCTRL_DISABLE
        };
        uart_param_config(UART_NUM_0, &uart_config);
        uart_driver_install(UART_NUM_0, 2048, 0, 0, NULL, 0);
    }
#endif
}

static int console_read_byte(uint8_t *ch, TickType_t wait_ticks) {
#if CONFIG_IDF_TARGET_ESP32C3
    return usb_serial_jtag_read_bytes(ch, 1, wait_ticks);
#else
    return uart_read_bytes(UART_NUM_0, ch, 1, wait_ticks);
#endif
}

static bool uart_read_line_ex(char *buffer, size_t max_len, TickType_t timeout_ticks, bool echo) {
    size_t idx = 0;
    memset(buffer, 0, max_len);
    TickType_t start = xTaskGetTickCount();

    while (idx == 0) {
        if (timeout_ticks != portMAX_DELAY && (xTaskGetTickCount() - start) >= timeout_ticks) {
            return false;
        }
        uint8_t ch = 0;
        int len = console_read_byte(&ch, pdMS_TO_TICKS(50));
        if (len > 0) {
            if (ch == '\r' || ch == '\n') continue;
            if (ch >= 32 && ch <= 126) {
                buffer[idx++] = (char)ch;
                if (echo) { printf("%c", ch); fflush(stdout); }
                break;
            }
        }
    }

    while (timeout_ticks == portMAX_DELAY || (xTaskGetTickCount() - start) < timeout_ticks) {
        uint8_t ch = 0;
        int len = console_read_byte(&ch, pdMS_TO_TICKS(50));
        if (len > 0) {
            if (ch == '\r' || ch == '\n') {
                if (echo) { printf("\r\n"); fflush(stdout); }
                buffer[idx] = '\0';
                return true;
            } else if ((ch == '\b' || ch == 127) && echo) {
                if (idx > 0) {
                    idx--;
                    buffer[idx] = '\0';
                    printf("\b \b");
                    fflush(stdout);
                }
            } else if (ch >= 32 && ch <= 126 && idx < max_len - 1) {
                buffer[idx++] = (char)ch;
                if (echo) { printf("%c", ch); fflush(stdout); }
            }
        }
    }

    buffer[idx] = '\0';
    return (idx > 0);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool decode_hex(const char *hex, uint8_t *out, size_t out_len) {
    if (strlen(hex) != out_len * 2) return false;
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int decode_b64_line(const char *in, uint8_t *out, size_t out_cap) {
    size_t n = strlen(in);
    size_t out_pos = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        if (in[i] == '=' || in[i] == ' ' || in[i] == '\t') continue;
        int v = b64_val(in[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out_pos >= out_cap) return -1;
            out[out_pos++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    return (int)out_pos;
}

static size_t encode_b64_chunk(const uint8_t *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16)
                   | ((i + 1 < len) ? ((uint32_t)in[i + 1] << 8) : 0)
                   | ((i + 2 < len) ? (uint32_t)in[i + 2] : 0);
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 63] : '=';
    }
    out[o] = '\0';
    return o;
}

static void base32_encode_lower(char *out, const uint8_t *in, size_t len) {
    static const char alpha[] = "abcdefghijklmnopqrstuvwxyz234567";
    size_t out_i = 0;
    uint32_t buf = 0;
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        buf = (buf << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[out_i++] = alpha[(buf >> bits) & 0x1F];
        }
    }
    if (bits > 0) {
        out[out_i++] = alpha[(buf << (5 - bits)) & 0x1F];
    }
    out[out_i] = '\0';
}

/* ====================================================================
   3. NVS WI-FI CREDENTIALS & SPIFFS ONION KEYS / HTML
   ==================================================================== */
static esp_err_t load_wifi_credentials(char *ssid, size_t max_ssid, char *pass, size_t max_pass) {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("tor_cfg", NVS_READONLY, &nvs);
    if (err != ESP_OK) return err;

    err = nvs_get_str(nvs, "wifi_ssid", ssid, &max_ssid);
    if (err == ESP_OK) {
        err = nvs_get_str(nvs, "wifi_pass", pass, &max_pass);
    }
    nvs_close(nvs);
    return err;
}

static esp_err_t save_wifi_credentials(const char *ssid, const char *pass) {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("tor_cfg", NVS_READWRITE, &nvs);
    if (err != ESP_OK) return err;

    err = nvs_set_str(nvs, "wifi_ssid", ssid);
    if (err == ESP_OK) {
        err = nvs_set_str(nvs, "wifi_pass", pass);
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
    }
    nvs_close(nvs);
    return err;
}

static void erase_wifi_credentials(void) {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("tor_cfg", NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        nvs_erase_all(nvs);
        nvs_commit(nvs);
        nvs_close(nvs);
        printf("\r\n[NVS] Konfigurasi Wi-Fi telah dihapus dari flash!\r\n");
    }
}

static bool write_onion_key_files(const char *hostname, const uint8_t pub[32], const uint8_t sec[64]) {
    bool ok = true;
    FILE *fh = fopen("/spiffs/my_onion/hostname", "wb");
    if (!fh || fwrite(hostname, 1, strlen(hostname), fh) != strlen(hostname)) ok = false;
    if (fh) fclose(fh);

    FILE *fpub = fopen("/spiffs/my_onion/public_key_ed25519", "wb");
    if (!fpub || fwrite(pub, 1, 32, fpub) != 32) ok = false;
    if (fpub) fclose(fpub);

    FILE *fsec = fopen("/spiffs/my_onion/private_key_ed25519", "wb");
    if (!fsec || fwrite(sec, 1, 64, fsec) != 64) ok = false;
    if (fsec) fclose(fsec);

    return ok;
}

static void ensure_service_keys_exist(void) {
    struct stat st_h, st_pub, st_sec;
    if (stat("/spiffs/my_onion/hostname", &st_h) == 0 && st_h.st_size >= 62 &&
        stat("/spiffs/my_onion/public_key_ed25519", &st_pub) == 0 && st_pub.st_size == 32 &&
        stat("/spiffs/my_onion/private_key_ed25519", &st_sec) == 0 && st_sec.st_size == 64) {
        FILE *f = fopen("/spiffs/my_onion/hostname", "r");
        if (f) {
            char buf[80] = {0};
            if (fgets(buf, sizeof(buf), f)) {
                char *nl = strchr(buf, '\n');
                if (nl) *nl = '\0';
                strncpy(g_active_onion_addr, buf, sizeof(g_active_onion_addr) - 1);
            }
            fclose(f);
        }
        ESP_LOGI(TAG, "Kunci .onion ditemukan di SPIFFS: %s", g_active_onion_addr);
        return;
    }

    ESP_LOGI(TAG, "Belum ada kunci .onion di SPIFFS; men-generate kunci Ed25519 v3 acak...");
    uint8_t seed[32], expanded[64], pub[32];
    esp_fill_random(seed, sizeof(seed));

    wc_Sha512 sha512;
    wc_InitSha512(&sha512);
    wc_Sha512Update(&sha512, seed, sizeof(seed));
    wc_Sha512Final(&sha512, expanded);
    wc_Sha512Free(&sha512);
    expanded[0] &= 248;
    expanded[31] &= 63;
    expanded[31] |= 64;

    ed25519_key key;
    wc_ed25519_init(&key);
    memcpy(key.k, expanded, 64);
    key.privKeySet = 1;
    key.expanded = 1;
    key.no_clamp = 1;
    int mk_ret = wc_ed25519_make_public(&key, pub, 32);
    wc_ed25519_free(&key);
    if (mk_ret != 0) {
        ESP_LOGE(TAG, "Gagal menghitung public key Ed25519 (ret=%d)", mk_ret);
        return;
    }

    uint8_t csum[32], raw[35], ver = 0x03;
    wc_Sha3 sha3;
    wc_InitSha3_256(&sha3, NULL, INVALID_DEVID);
    wc_Sha3_256_Update(&sha3, (const unsigned char *)".onion checksum", 15);
    wc_Sha3_256_Update(&sha3, pub, 32);
    wc_Sha3_256_Update(&sha3, &ver, 1);
    wc_Sha3_256_Final(&sha3, csum);
    wc_Sha3_256_Free(&sha3);

    memcpy(raw, pub, 32);
    memcpy(raw + 32, csum, 2);
    raw[34] = ver;

    char hostname[72];
    base32_encode_lower(hostname, raw, 35);
    strcat(hostname, ".onion");

    if (write_onion_key_files(hostname, pub, expanded)) {
        strncpy(g_active_onion_addr, hostname, sizeof(g_active_onion_addr) - 1);
        ESP_LOGI(TAG, "Domain .onion baru berhasil dibuat: %s", g_active_onion_addr);
    } else {
        ESP_LOGE(TAG, "Gagal menulis kunci .onion baru ke SPIFFS!");
    }
}

/* ====================================================================
   4. SERIAL STUDIO COMMAND PROCESSOR (DASHBOARD WEBSERIAL & TERMINAL)
   ==================================================================== */
static void print_status_report(void) {
    char stage_buf[96];
    int pct = 0;
    format_tor_progress(stage_buf, sizeof(stage_buf), &pct);
    bool is_custom = false;
    size_t html_sz = get_active_html_len(&is_custom);
    uint32_t heap = (uint32_t)esp_get_free_heap_size();
    uint32_t uptime = (uint32_t)(esp_timer_get_time() / 1000000ULL);

    printf("\r\n--- STATUS ESPTOR ---\r\n");
    printf("Status Tor   : [%d%%] %s\r\n", pct, stage_buf);
    printf("Alamat Onion : http://%s\r\n", g_active_onion_addr);
    printf("HTML Aktif   : %s (%u bytes)\r\n", is_custom ? "Custom SPIFFS" : "Default Embedded", (unsigned)html_sz);
    printf("Pengunjung   : %u hits\r\n", (unsigned)g_tor_visitor_hits);
    printf("Free Heap    : %u bytes\r\n", (unsigned)heap);
    printf("Uptime       : %u detik\r\n", (unsigned)uptime);
    printf("------------------------\r\n");
    printf("@STATUS {\"pct\":%d,\"ready\":%d,\"wifi\":%d,\"guard\":%d,\"onion\":\"%s\",\"heap\":%u,\"hits\":%u,\"custom_html\":%d,\"html_bytes\":%u,\"uptime\":%u,\"stage\":\"%s\"}\r\n",
        pct, g_tor_service_ready ? 1 : 0, g_wifi_connected ? 1 : 0, g_tor_guard_live ? 1 : 0,
        g_active_onion_addr, (unsigned)heap, (unsigned)g_tor_visitor_hits,
        is_custom ? 1 : 0, (unsigned)html_sz, (unsigned)uptime, stage_buf);
    fflush(stdout);
}

static void scan_wifi_and_print(void) {
    bool started_for_scan = false;
    if (!g_wifi_started) {
        g_wifi_scan_only = true;
        if (esp_wifi_set_mode(WIFI_MODE_STA) != ESP_OK || esp_wifi_start() != ESP_OK) {
            g_wifi_scan_only = false;
            printf("@ERR SCAN_START\r\n");
            fflush(stdout);
            return;
        }
        g_wifi_started = true;
        started_for_scan = true;
#if CONFIG_IDF_TARGET_ESP32C3
        /* ESP32-C3 SuperMini ceramic antenna is unstable at full 20 dBm TX power */
        esp_wifi_set_max_tx_power(34);
#endif
        vTaskDelay(pdMS_TO_TICKS(150));
    }

    wifi_scan_config_t scan_cfg = { 0 };
    if (esp_wifi_scan_start(&scan_cfg, true) != ESP_OK) {
        if (started_for_scan) {
            esp_wifi_stop();
            g_wifi_started = false;
            g_wifi_scan_only = false;
        }
        printf("@ERR SCAN_FAIL\r\n");
        fflush(stdout);
        return;
    }

    uint16_t max_aps = 16;
    wifi_ap_record_t *aps = (wifi_ap_record_t *)calloc(max_aps, sizeof(wifi_ap_record_t));
    if (!aps) {
        if (started_for_scan) {
            esp_wifi_stop();
            g_wifi_started = false;
            g_wifi_scan_only = false;
        }
        printf("@ERR SCAN_OOM\r\n");
        fflush(stdout);
        return;
    }
    uint16_t count = max_aps;
    esp_wifi_scan_get_ap_records(&count, aps);

    printf("@SCAN_BEGIN\r\n");
    for (uint16_t i = 0; i < count; i++) {
        const char *ssid = (const char *)aps[i].ssid;
        if (ssid[0] == '\0') continue;
        bool dup = false;
        for (uint16_t j = 0; j < i; j++) {
            if (strcmp((const char *)aps[j].ssid, ssid) == 0) { dup = true; break; }
        }
        if (dup) continue;
        char esc[96];
        size_t o = 0;
        for (size_t k = 0; ssid[k] && o < sizeof(esc) - 3; k++) {
            unsigned char ch = (unsigned char)ssid[k];
            if (ch < 32) continue;
            if (ch == '"' || ch == '\\') esc[o++] = '\\';
            esc[o++] = (char)ch;
        }
        esc[o] = '\0';
        printf("@AP {\"ssid\":\"%s\",\"rssi\":%d,\"auth\":%d}\r\n",
            esc, (int)aps[i].rssi, aps[i].authmode == WIFI_AUTH_OPEN ? 0 : 1);
    }
    printf("@SCAN_END\r\n");
    fflush(stdout);
    free(aps);

    if (started_for_scan) {
        esp_wifi_stop();
        g_wifi_started = false;
        g_wifi_scan_only = false;
    }
}

static bool handle_studio_command(const char *cmd) {
    if (strcmp(cmd, "reset") == 0 || strcmp(cmd, "reset-wifi") == 0) {
        printf("\r\n@OK RESET_WIFI\r\n");
        erase_wifi_credentials();
        vTaskDelay(pdMS_TO_TICKS(500));
        esp_restart();
        return true;
    }
    if (strcmp(cmd, "restart") == 0 || strcmp(cmd, "reboot") == 0) {
        printf("\r\n@OK REBOOT\r\n");
        fflush(stdout);
        vTaskDelay(pdMS_TO_TICKS(300));
        esp_restart();
        return true;
    }
    if (strcmp(cmd, "status") == 0 || strcmp(cmd, "info") == 0) {
        print_status_report();
        return true;
    }
    if (strcmp(cmd, "scan_wifi") == 0 || strcmp(cmd, "scan") == 0) {
        scan_wifi_and_print();
        return true;
    }
    if (strncmp(cmd, "wifi ", 5) == 0) {
        const char *arg = cmd + 5;
        const char *sep = strchr(arg, '|');
        if (!sep || sep == arg) {
            printf("@ERR WIFI_FORMAT Gunakan: wifi <ssid>|<pass>\r\n");
            fflush(stdout);
            return true;
        }
        char ssid[33] = {0}, pass[65] = {0};
        size_t slen = (size_t)(sep - arg);
        if (slen >= sizeof(ssid)) slen = sizeof(ssid) - 1;
        memcpy(ssid, arg, slen);
        strncpy(pass, sep + 1, sizeof(pass) - 1);
        if (save_wifi_credentials(ssid, pass) == ESP_OK) {
            printf("@OK WIFI %s\r\n", ssid);
            fflush(stdout);
            vTaskDelay(pdMS_TO_TICKS(400));
            esp_restart();
        } else {
            printf("@ERR WIFI_SAVE\r\n");
            fflush(stdout);
        }
        return true;
    }
    if (strcmp(cmd, "clear_html") == 0) {
        unlink(CUSTOM_HTML_PATH);
        printf("@OK CLEAR_HTML\r\n");
        fflush(stdout);
        return true;
    }
    if (strcmp(cmd, "get_html") == 0) {
        uint8_t raw[180];
        char b64[244];
        bool is_custom = false;
        size_t total = get_active_html_len(&is_custom);
        g_serial_transfer_busy = true;
        printf("@GET_HTML_BEGIN %u %s\r\n", (unsigned)total, is_custom ? "custom" : "default");
        fflush(stdout);
        int chunks = 0;
        if (is_custom) {
            FILE *fp = fopen(CUSTOM_HTML_PATH, "rb");
            if (fp) {
                size_t got;
                while ((got = fread(raw, 1, sizeof(raw), fp)) > 0) {
                    encode_b64_chunk(raw, got, b64);
                    printf("@GET_DATA %s\r\n", b64);
                    if (++chunks % 8 == 0) { fflush(stdout); vTaskDelay(pdMS_TO_TICKS(2)); }
                }
                fclose(fp);
            }
        } else {
            size_t off = 0;
            while (off < total) {
                size_t n = (total - off > sizeof(raw)) ? sizeof(raw) : (total - off);
                encode_b64_chunk((const uint8_t *)index_html_start + off, n, b64);
                printf("@GET_DATA %s\r\n", b64);
                off += n;
                if (++chunks % 8 == 0) { fflush(stdout); vTaskDelay(pdMS_TO_TICKS(2)); }
            }
        }
        printf("@GET_HTML_END\r\n");
        fflush(stdout);
        g_serial_transfer_busy = false;
        return true;
    }
    if (strncmp(cmd, "put_html ", 9) == 0) {
        long expected = strtol(cmd + 9, NULL, 10);
        if (expected <= 0 || expected > CUSTOM_HTML_MAX_BYTES) {
            printf("@ERR PUT_HTML_SIZE Maksimal %d bytes\r\n", CUSTOM_HTML_MAX_BYTES);
            fflush(stdout);
            return true;
        }
        FILE *fp = fopen(CUSTOM_HTML_TMP_PATH, "wb");
        if (!fp) {
            printf("@ERR PUT_HTML_OPEN\r\n");
            fflush(stdout);
            return true;
        }
        g_serial_transfer_busy = true;
        printf("@READY PUT_HTML\r\n");
        fflush(stdout);

        char line[384];
        uint8_t dec[288];
        size_t total_written = 0;
        bool ok = true;
        while (uart_read_line_ex(line, sizeof(line), pdMS_TO_TICKS(15000), false)) {
            if (strcmp(line, "END_PUT") == 0) break;
            if (strncmp(line, "DATA ", 5) != 0) { ok = false; break; }
            int n = decode_b64_line(line + 5, dec, sizeof(dec));
            if (n < 0 || total_written + (size_t)n > CUSTOM_HTML_MAX_BYTES) { ok = false; break; }
            if (n > 0 && fwrite(dec, 1, (size_t)n, fp) != (size_t)n) { ok = false; break; }
            total_written += (size_t)n;
            printf("@ACK %u\r\n", (unsigned)total_written);
            fflush(stdout);
        }
        fclose(fp);
        g_serial_transfer_busy = false;

        if (ok && total_written == (size_t)expected) {
            unlink(CUSTOM_HTML_PATH);
            rename(CUSTOM_HTML_TMP_PATH, CUSTOM_HTML_PATH);
            printf("@OK PUT_HTML %u\r\n", (unsigned)total_written);
        } else {
            unlink(CUSTOM_HTML_TMP_PATH);
            printf("@ERR PUT_HTML_MISMATCH got=%u expected=%ld\r\n", (unsigned)total_written, expected);
        }
        fflush(stdout);
        return true;
    }
    if (strncmp(cmd, "put_key ", 8) == 0) {
        const char *p1 = cmd + 8;
        const char *sep1 = strchr(p1, '|');
        const char *sep2 = sep1 ? strchr(sep1 + 1, '|') : NULL;
        if (!sep1 || !sep2) {
            printf("@ERR PUT_KEY_FORMAT\r\n");
            fflush(stdout);
            return true;
        }
        char hostname[72] = {0};
        size_t hlen = (size_t)(sep1 - p1);
        if (hlen < 62 || hlen >= sizeof(hostname)) {
            printf("@ERR PUT_KEY_HOST\r\n");
            fflush(stdout);
            return true;
        }
        memcpy(hostname, p1, hlen);
        if (strcmp(hostname + hlen - 6, ".onion") != 0) {
            printf("@ERR PUT_KEY_SUFFIX\r\n");
            fflush(stdout);
            return true;
        }
        char pub_hex[65] = {0}, sec_hex[129] = {0};
        size_t pub_hlen = (size_t)(sep2 - (sep1 + 1));
        if (pub_hlen != 64 || strlen(sep2 + 1) != 128) {
            printf("@ERR PUT_KEY_LEN\r\n");
            fflush(stdout);
            return true;
        }
        memcpy(pub_hex, sep1 + 1, 64);
        memcpy(sec_hex, sep2 + 1, 128);
        uint8_t pub[32], sec[64];
        if (!decode_hex(pub_hex, pub, 32) || !decode_hex(sec_hex, sec, 64)) {
            printf("@ERR PUT_KEY_HEX\r\n");
            fflush(stdout);
            return true;
        }
        if (write_onion_key_files(hostname, pub, sec)) {
            unlink("/spiffs/init_v3_md");
            unlink("/spiffs/hsdir_list");
            strncpy(g_active_onion_addr, hostname, sizeof(g_active_onion_addr) - 1);
            printf("@OK PUT_KEY %s\r\n", hostname);
        } else {
            printf("@ERR PUT_KEY_WRITE\r\n");
        }
        fflush(stdout);
        return true;
    }
    if (strcmp(cmd, "clear_key") == 0) {
        unlink("/spiffs/my_onion/hostname");
        unlink("/spiffs/my_onion/public_key_ed25519");
        unlink("/spiffs/my_onion/private_key_ed25519");
        unlink("/spiffs/init_v3_md");
        unlink("/spiffs/hsdir_list");
        printf("@OK CLEAR_KEY\r\n");
        fflush(stdout);
        return true;
    }
    if (strcmp(cmd, "help") == 0) {
        printf("\r\n--- PERINTAH TERMINAL ESPTOR ---\r\n");
        printf(" - status                     : Status Tor, alamat .onion, heap, hits\r\n");
        printf(" - scan_wifi                  : Pindai jaringan Wi-Fi 2.4 GHz sekitar\r\n");
        printf(" - wifi <ssid>|<pass>         : Simpan Wi-Fi baru & reboot\r\n");
        printf(" - clear_html                 : Hapus HTML kustom (kembali ke default)\r\n");
        printf(" - clear_key                  : Hapus key agar generate .onion baru\r\n");
        printf(" - restart                    : Reboot ESP32 tanpa hapus pengaturan\r\n");
        printf(" - reset                      : Hapus Wi-Fi di NVS & reboot ke setup\r\n");
        printf(" - help                       : Tampilkan daftar perintah ini\r\n");
        printf("--------------------------------\r\n");
        fflush(stdout);
        return true;
    }
    return false;
}

static void uart_console_task(void *pvParameters) {
    (void)pvParameters;
    char cmd[320];
    while (1) {
        /* echo=false so put_key private keys and wifi passwords never print to terminal */
        if (uart_read_line_ex(cmd, sizeof(cmd), portMAX_DELAY, false)) {
            handle_studio_command(cmd);
        }
    }
}

/* ====================================================================
   5. STORAGE SPIFFS & WI-FI (INFINITE AUTO-RECONNECT)
   ==================================================================== */
static void init_spiffs(void) {
    esp_vfs_spiffs_conf_t conf = {
        .base_path = "/spiffs",
        .partition_label = "storage",
        .max_files = 16,
        .format_if_mount_failed = true
    };
    esp_err_t ret = esp_vfs_spiffs_register(&conf);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Gagal mount SPIFFS (%s)", esp_err_to_name(ret));
    } else {
        ESP_LOGI(TAG, "SPIFFS internal berhasil di-mount di /spiffs");
    }
}

static int s_retry_num = 0;

static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data) {
    (void)arg;
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        if (!g_wifi_scan_only) esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        g_wifi_connected = false;
        if (g_wifi_scan_only) return;
        if (g_wifi_setup_done) {
            /* 24/7 mode: keep trying to reconnect indefinitely */
            ESP_LOGW(TAG, "[WIFI] Terputus, mencoba menyambung ulang (24/7 auto-reconnect)...");
            esp_wifi_connect();
        } else if (s_retry_num < 5) {
            esp_wifi_connect();
            s_retry_num++;
            ESP_LOGW(TAG, "Mencoba menyambung ulang ke Wi-Fi... (%d/5)", s_retry_num);
        } else {
            xEventGroupSetBits(wifi_event_group, FAIL_BIT);
        }
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *event = (ip_event_got_ip_t *)event_data;
        ESP_LOGI(TAG, "Wi-Fi Terhubung! Alamat IP: " IPSTR, IP2STR(&event->ip_info.ip));
        s_retry_num = 0;
        g_wifi_connected = true;
        xEventGroupSetBits(wifi_event_group, CONNECTED_BIT);
    }
}

static void prompt_and_configure_wifi(char *ssid, size_t max_ssid, char *pass, size_t max_pass) {
    char line[320];
    while (1) {
        printf("\r\n==================================================\r\n");
        printf("[SETUP]  PENGATURAN WI-FI ESPTOR\r\n");
        printf("==================================================\r\n");
        printf("Ketik Nama Wi-Fi (SSID) lalu ENTER (atau gunakan Dashboard WebSerial):\r\n> ");
        fflush(stdout);

        /* echo=false prevents put_key / wifi commands from exposing secrets in terminal */
        if (!uart_read_line_ex(line, sizeof(line), portMAX_DELAY, false) || strlen(line) == 0) continue;
        printf("\r\n");
        if (handle_studio_command(line)) continue;
        printf("%s\r\n", line);
        fflush(stdout);

        strncpy(ssid, line, max_ssid - 1);
        ssid[max_ssid - 1] = '\0';

        printf("Ketik Password Wi-Fi '%s' lalu ENTER ('none' jika terbuka):\r\n> ", ssid);
        fflush(stdout);

        if (uart_read_line_ex(pass, max_pass, portMAX_DELAY, false)) {
            printf("********\r\n");
            fflush(stdout);
            if (strcmp(pass, "none") == 0 || strcmp(pass, "-") == 0) {
                memset(pass, 0, max_pass);
            }
        }
        save_wifi_credentials(ssid, pass);
        printf("[OK] Kredensial Wi-Fi '%s' disimpan ke NVS!\r\n\r\n", ssid);
        break;
    }
}

static void wifi_init_sta(void) {
    wifi_event_group = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    esp_event_handler_instance_t instance_any_id;
    esp_event_handler_instance_t instance_got_ip;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, &instance_any_id));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL, &instance_got_ip));

    char ssid[33] = {0};
    char pass[65] = {0};

    while (1) {
        esp_err_t load_err = load_wifi_credentials(ssid, sizeof(ssid), pass, sizeof(pass));
        if (load_err == ESP_OK && strlen(ssid) > 0) {
            printf("\r\n[WIFI] Wi-Fi Terdaftar: %s (ketik 'reset' dalam 3 detik untuk ganti)\r\n> ", ssid);
            fflush(stdout);

            char input[320] = {0};
            if (uart_read_line_ex(input, sizeof(input), pdMS_TO_TICKS(3000), false)) {
                if (strcmp(input, "reset") == 0 || input[0] == 'r' || input[0] == 'R') {
                    erase_wifi_credentials();
                    memset(ssid, 0, sizeof(ssid));
                    memset(pass, 0, sizeof(pass));
                    prompt_and_configure_wifi(ssid, sizeof(ssid), pass, sizeof(pass));
                } else {
                    printf("\r\n");
                    handle_studio_command(input);
                }
            }
        } else {
            prompt_and_configure_wifi(ssid, sizeof(ssid), pass, sizeof(pass));
        }

        wifi_config_t wifi_config = { 0 };
        strncpy((char *)wifi_config.sta.ssid, ssid, sizeof(wifi_config.sta.ssid) - 1);
        strncpy((char *)wifi_config.sta.password, pass, sizeof(wifi_config.sta.password) - 1);
        wifi_config.sta.threshold.authmode = (strlen(pass) > 0) ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;

        if (g_wifi_started) {
            esp_wifi_stop();
            g_wifi_started = false;
        }
        g_wifi_scan_only = false;
        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
        ESP_ERROR_CHECK(esp_wifi_start());
        g_wifi_started = true;
        esp_wifi_set_ps(WIFI_PS_NONE);
#if CONFIG_IDF_TARGET_ESP32C3
        /* ESP32-C3 SuperMini ceramic antenna is unstable at full 20 dBm TX power */
        esp_wifi_set_max_tx_power(34);
#endif

        printf("\r\nMenghubungkan ke Wi-Fi '%s'...\r\n", ssid);
        s_retry_num = 0;
        xEventGroupClearBits(wifi_event_group, CONNECTED_BIT | FAIL_BIT);

        EventBits_t bits = xEventGroupWaitBits(wifi_event_group, CONNECTED_BIT | FAIL_BIT, pdFALSE, pdFALSE, pdMS_TO_TICKS(15000));
        if (bits & CONNECTED_BIT) {
            g_wifi_setup_done = true;
            printf("\r\n[OK] Berhasil terhubung ke Wi-Fi '%s'!\r\n", ssid);
            break;
        } else {
            printf("\r\n[FAIL] Gagal terhubung ke Wi-Fi '%s'!\r\n", ssid);
            esp_wifi_stop();
            g_wifi_started = false;
            /* Keep saved credentials if router is merely rebooting after 1 retry prompt */
            erase_wifi_credentials();
        }
    }
}

/* ====================================================================
   6. SINKRONISASI WAKTU NTP & TASK TOR DAEMON
   ==================================================================== */
static void sync_time_sntp(void) {
#if __has_include("esp_netif_sntp.h")
    esp_sntp_config_t config = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
    esp_netif_sntp_init(&config);
    time_t now = 0;
    struct tm timeinfo = { 0 };
    int retry = 0;
    while (time(&now) < 1700000000 && ++retry < 30) {
        esp_netif_sntp_sync_wait(pdMS_TO_TICKS(2000));
    }
#else
    sntp_setoperatingmode(SNTP_OPMODE_POLL);
    sntp_setservername(0, "pool.ntp.org");
    sntp_setservername(1, "time.google.com");
    sntp_setservername(2, "time.cloudflare.com");
    sntp_init();
    time_t now = 0;
    struct tm timeinfo = { 0 };
    int retry = 0;
    while (time(&now) < 1700000000 && ++retry < 30) {
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
#endif
    time(&now);
    localtime_r(&now, &timeinfo);
    char tbuf[32];
    strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S UTC", &timeinfo);
    ESP_LOGI(TAG, "Waktu NTP sinkron: %s", tbuf);
}

static void tor_service_task(void *pvParameters) {
    (void)pvParameters;
    ESP_LOGI(TAG, "Memulai ESPTOR v3 (build %s %s)...", __DATE__, __TIME__);
    int64_t bootstrap_started = esp_timer_get_time();

    /* Pastikan kunci .onion ada di SPIFFS (existing, imported via Dashboard, atau auto-generated) */
    ensure_service_keys_exist();

    struct stat st_done, st_hsdir;
    bool cache_valid = (stat("/spiffs/init_v3_md", &st_done) == 0) &&
                       (stat("/spiffs/hsdir_list", &st_hsdir) == 0 && st_hsdir.st_size >= 216);

    if (!cache_valid) {
        unlink("/spiffs/init_done");
        unlink("/spiffs/init_batch_v1");
        unlink("/spiffs/init_v3_md");
        unlink("/spiffs/consensus");
        unlink("/spiffs/fast_list");
        unlink("/spiffs/cache_list");
        unlink("/spiffs/hsdir_list");
        unlink("/spiffs/md_refs");
        ESP_LOGI(TAG, "Cache Tor v3 belum ada/valid, membersihkan untuk download microdesc segar...");
    } else {
        ESP_LOGI(TAG, "Cache konsensus Tor v3 valid ditemukan di SPIFFS.");
    }

    unlink("/spiffs/my_onion/ready");

    if (d_minitor_INIT() < 0) {
        ESP_LOGE(TAG, "Inisialisasi ESPTOR GAGAL!");
        g_tor_init_failed = true;
        unlink("/spiffs/init_v3_md");
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "[BOOT] directory_ms=%llu free_heap=%u min_heap=%u",
        (unsigned long long)((esp_timer_get_time() - bootstrap_started) / 1000),
        (unsigned)esp_get_free_heap_size(), (unsigned)esp_get_minimum_free_heap_size());

    FILE *fdone = fopen("/spiffs/init_v3_md", "w");
    if (fdone) { fputs("done", fdone); fclose(fdone); }

    /* Daftarkan HTML bawaan + path HTML kustom SPIFFS (streaming 498-byte, 0 extra RAM) */
    v_minitor_set_static_html(index_html_start, get_embedded_index_html_len());
    v_minitor_set_static_html_path(CUSTOM_HTML_PATH);
    bool is_custom = false;
    size_t active_len = get_active_html_len(&is_custom);
    ESP_LOGI(TAG, "Direct Static HTTP aktif (%s, %u bytes).",
        is_custom ? CUSTOM_HTML_PATH : "embedded default", (unsigned)active_len);

    if (d_setup_onion_service(8080, 80, "/spiffs/my_onion") < 0) {
        ESP_LOGE(TAG, "Gagal membuat Onion Service!");
        g_tor_init_failed = true;
        vTaskDelete(NULL);
        return;
    }

    FILE *fh = fopen("/spiffs/my_onion/hostname", "r");
    if (fh) {
        char onion_addr[100] = {0};
        if (fgets(onion_addr, sizeof(onion_addr), fh) != NULL) {
            char *nl = strchr(onion_addr, '\n');
            if (nl) *nl = 0;
            strncpy(g_active_onion_addr, onion_addr, sizeof(g_active_onion_addr) - 1);
        }
        fclose(fh);
    }

    ESP_LOGI(TAG, "Target domain: http://%s", g_active_onion_addr);

    int wait_secs = 0;
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(5000));
        wait_secs += 5;

        FILE *fr = fopen("/spiffs/my_onion/ready", "r");
        if (fr) {
            fclose(fr);
            g_tor_service_ready = true;
            ESP_LOGI(TAG, "==================================================");
            ESP_LOGI(TAG, "[100%%] ESPTOR ONLINE: http://%s", g_active_onion_addr);
            ESP_LOGI(TAG, "Boot %llus | Free heap %u B",
                (unsigned long long)((esp_timer_get_time() - bootstrap_started) / 1000000ULL),
                (unsigned)esp_get_free_heap_size());
            ESP_LOGI(TAG, "==================================================");
            print_status_report();
            break;
        } else if (g_tor_hsdir_failed) {
            ESP_LOGE(TAG, "[ERR] Semua HSDir menolak descriptor (0/%d OK). Auto-reboot watchdog aktif...",
                (g_tor_hsdir_total > 0) ? g_tor_hsdir_total : 16);
            g_tor_init_failed = true;
            print_status_report();
            break;
        } else if (wait_secs % 15 == 0) {
            char stage_buf[96];
            int pct = 0;
            format_tor_progress(stage_buf, sizeof(stage_buf), &pct);
            ESP_LOGI(TAG, "[%d%%] %s (%ds, heap=%u)",
                pct, stage_buf, wait_secs, (unsigned)esp_get_free_heap_size());
        }
    }

    vTaskDelete(NULL);
}

void app_main(void) {
    /* Kurangi log spam bawaan driver Wi-Fi / PHY / GPIO agar log ESPTOR bersih */
    esp_log_level_set("wifi", ESP_LOG_WARN);
    esp_log_level_set("wifi_init", ESP_LOG_WARN);
    esp_log_level_set("phy_init", ESP_LOG_WARN);
    esp_log_level_set("gpio", ESP_LOG_WARN);
    esp_log_level_set("system_api", ESP_LOG_WARN);
    esp_log_level_set("esp_netif_handlers", ESP_LOG_WARN);

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    uart_init_input();
    init_spiffs();

    /* Jalankan LED indikator GPIO2 + 24/7 Watchdog sejak awal boot */
    xTaskCreate(&status_watchdog_task, "led_wdt_task", 2048, NULL, 2, NULL);

    wifi_init_sta();
    sync_time_sntp();

    xTaskCreate(&uart_console_task, "console_task", 4096, NULL, 3, NULL);
    xTaskCreate(&tor_service_task, "tor_task", 10240, NULL, 5, NULL);
}
