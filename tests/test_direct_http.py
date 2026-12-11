"""End-to-end verification of patch_minitor.py + Direct Static HTTP C logic."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMMIT = "0a1e93bb4f0fac27a74353710eeaa54c8b3c0b8b"

UPSTREAM_FILES = [
    "include/config.h",
    "include/minitor_service.h",
    "h/consensus.h",
    "h/constants.h",
    "h/port.h",
    "h/models/relay.h",
    "src/minitor.c",
    "src/models/relay.c",
    "src/models/revision_counter.c",
    "src/consensus.c",
    "src/connections.c",
    "src/cell.c",
    "src/circuit.c",
    "src/core.c",
    "src/onion_service.c",
    "src/port.c",
]


def fetch_upstream_minitor(comp_dir: Path) -> None:
    for rel in UPSTREAM_FILES:
        dst = comp_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://raw.githubusercontent.com/jpbland1/minitor/{COMMIT}/{rel}"
        req = urllib.request.Request(url, headers={"User-Agent": "Agent"})
        data = urllib.request.urlopen(req, timeout=20).read()
        dst.write_bytes(data)


def find_c_compiler():
    for candidate in ("gcc", "clang", "cc"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def extract_direct_http_block(onion_service_c: str) -> str:
    start = onion_service_c.index("/* === Direct Static HTTP Responder")
    end = onion_service_c.index("void v_onion_service_handle_local_tcp_data(")
    return onion_service_c[start:end]


HARNESS_TEMPLATE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MINITOR_TAG "MINITOR"
#define MINITOR_LOG(tag, fmt, ...) do { } while (0)
#define CELL_LEN 514
#define FIXED_CELL_OFFSET 2
#define MINITOR_CELL_LEN (CELL_LEN + FIXED_CELL_OFFSET)
#define FIXED_CELL_HEADER_SIZE 5
#define RELAY_CELL_HEADER_SIZE 11
#define PAYLOAD_LEN (CELL_LEN - 5)
#define RELAY_PAYLOAD_LEN (PAYLOAD_LEN - 11)
#define RELAY 3
#define RELAY_DATA 2
#define RELAY_END 3
#define REASON_CONNECTREFUSED 3
#define REASON_DONE 6

typedef struct { int dummy; } DoublyLinkedOnionRelayList;
typedef struct { int dummy; } HsCrypto;
typedef struct { int dummy; } DlConnection;
typedef struct {
    uint32_t circ_id;
    DoublyLinkedOnionRelayList relay_list;
    HsCrypto* hs_crypto;
} OnionCircuit;

typedef struct __attribute__((packed)) {
    uint16_t length;
    uint32_t circ_id;
    uint8_t command;
    union __attribute__((packed)) {
        struct __attribute__((packed)) {
            uint8_t relay_command;
            uint16_t recognized;
            uint16_t stream_id;
            uint32_t digest;
            uint16_t length;
            union __attribute__((packed)) {
                uint8_t data[RELAY_PAYLOAD_LEN];
                uint8_t destroy_code;
            };
        } relay;
    } payload;
} Cell;

static uint8_t g_captured[16384];
static size_t g_captured_len = 0;
static int g_data_cells = 0;
static int g_end_cells = 0;
static uint8_t g_last_end_reason = 0;

static void reset_capture(void) {
    g_captured_len = 0;
    g_data_cells = 0;
    g_end_cells = 0;
    g_last_end_reason = 0;
}

static int d_send_relay_cell_and_free(
    DlConnection* or_connection, Cell* cell,
    DoublyLinkedOnionRelayList* relay_list, HsCrypto* hs_crypto
) {
    (void)or_connection; (void)relay_list; (void)hs_crypto;
    assert(cell->command == RELAY);
    if (cell->payload.relay.relay_command == RELAY_DATA) {
        assert(cell->payload.relay.length <= RELAY_PAYLOAD_LEN);
        assert(g_captured_len + cell->payload.relay.length < sizeof(g_captured));
        memcpy(g_captured + g_captured_len, cell->payload.relay.data, cell->payload.relay.length);
        g_captured_len += cell->payload.relay.length;
        g_data_cells++;
    } else if (cell->payload.relay.relay_command == RELAY_END) {
        g_end_cells++;
        g_last_end_reason = cell->payload.relay.destroy_code;
    }
    free(cell);
    return 0;
}

/* === EXTRACTED PRODUCTION CODE === */
__DIRECT_HTTP_CODE__

static Cell make_data_cell(uint32_t cid, uint16_t sid, const char* s, size_t n) {
    Cell c;
    memset(&c, 0, sizeof(c));
    c.circ_id = cid;
    c.command = RELAY;
    c.payload.relay.relay_command = RELAY_DATA;
    c.payload.relay.stream_id = sid;
    c.payload.relay.length = (uint16_t)n;
    memcpy(c.payload.relay.data, s, n);
    return c;
}

int main(void) {
    OnionCircuit circ;
    memset(&circ, 0, sizeof(circ));
    circ.circ_id = 42;
    DlConnection conn = {0};

    /* 1. Single-cell GET / */
    const char* html = "<i>flemvium</i>";
    v_minitor_set_static_html(html, strlen(html));
    reset_capture();
    const char* req1 = "GET / HTTP/1.1\r\nHost: test.onion\r\n\r\n";
    Cell c1 = make_data_cell(42, 1, req1, strlen(req1));
    assert(d_direct_http_on_data(&circ, &conn, &c1) == 0);
    g_captured[g_captured_len] = '\0';
    assert(g_end_cells == 1 && g_last_end_reason == REASON_DONE);
    assert(strstr((char*)g_captured, "HTTP/1.1 200 OK\r\n") == (char*)g_captured);
    assert(strstr((char*)g_captured, "Content-Length: 15\r\n") != NULL);
    assert(strstr((char*)g_captured, "\r\n\r\n<i>flemvium</i>") != NULL);

    /* 2. Multi-cell Brave 900-byte HTTP header split across 2 cells (498 + remainder) */
    reset_capture();
    char big_req[920];
    int pos = snprintf(big_req, sizeof(big_req), "GET / HTTP/1.1\r\nHost: flem.onion\r\nUser-Agent: Brave/");
    while (pos < 890) big_req[pos++] = 'X';
    memcpy(big_req + pos, "\r\n\r\n", 4);
    pos += 4;
    Cell c2a = make_data_cell(42, 2, big_req, RELAY_PAYLOAD_LEN);
    assert(d_direct_http_on_data(&circ, &conn, &c2a) == 0);
    assert(g_data_cells == 0 && g_end_cells == 0); /* must wait for \r\n\r\n! */
    Cell c2b = make_data_cell(42, 2, big_req + RELAY_PAYLOAD_LEN, (size_t)(pos - RELAY_PAYLOAD_LEN));
    assert(d_direct_http_on_data(&circ, &conn, &c2b) == 0);
    g_captured[g_captured_len] = '\0';
    assert(g_end_cells == 1 && g_last_end_reason == REASON_DONE);
    assert(strstr((char*)g_captured, "\r\n\r\n<i>flemvium</i>") != NULL);

    /* 3. Favicon -> 204 No Content */
    reset_capture();
    const char* fav = "GET /favicon.ico HTTP/1.1\r\nHost: test.onion\r\n\r\n";
    Cell c3 = make_data_cell(42, 3, fav, strlen(fav));
    assert(d_direct_http_on_data(&circ, &conn, &c3) == 0);
    g_captured[g_captured_len] = '\0';
    assert(g_end_cells == 1 && g_last_end_reason == REASON_DONE);
    assert(strstr((char*)g_captured, "HTTP/1.1 204 No Content\r\n") == (char*)g_captured);
    assert(strstr((char*)g_captured, "flemvium") == NULL);

    /* 4. HEAD / -> 200 OK headers only, no body */
    reset_capture();
    const char* head = "HEAD / HTTP/1.1\r\nHost: test.onion\r\n\r\n";
    Cell c4 = make_data_cell(42, 4, head, strlen(head));
    assert(d_direct_http_on_data(&circ, &conn, &c4) == 0);
    g_captured[g_captured_len] = '\0';
    assert(g_end_cells == 1 && strstr((char*)g_captured, "HTTP/1.1 200 OK\r\n") == (char*)g_captured);
    assert(strstr((char*)g_captured, "flemvium") == NULL);

    /* 5. Large static HTML (2000 bytes -> chunked across multiple 498-byte RELAY_DATA cells) */
    char big_html[2001];
    memset(big_html, 'A', 2000);
    big_html[2000] = '\0';
    v_minitor_set_static_html(big_html, 2000);
    reset_capture();
    Cell c5 = make_data_cell(42, 5, req1, strlen(req1));
    assert(d_direct_http_on_data(&circ, &conn, &c5) == 0);
    g_captured[g_captured_len] = '\0';
    assert(g_data_cells >= 5); /* 1 hdr + ceil(2000/498)=5 body cells */
    assert(g_end_cells == 1 && g_last_end_reason == REASON_DONE);
    char* body = strstr((char*)g_captured, "\r\n\r\n");
    assert(body != NULL && strlen(body + 4) == 2000);

    /* 6. Custom SPIFFS file streaming overrides embedded fallback & increments visitor hits */
    const char* tmp_html_path = "test_custom_spiffs.html";
    FILE* tf = fopen(tmp_html_path, "wb");
    assert(tf != NULL);
    const char* custom_body = "<h1>Custom From SPIFFS</h1>";
    assert(fwrite(custom_body, 1, strlen(custom_body), tf) == strlen(custom_body));
    fclose(tf);
    v_minitor_set_static_html_path(tmp_html_path);
    uint32_t hits_before = g_tor_visitor_hits;
    reset_capture();
    Cell c6 = make_data_cell(42, 6, req1, strlen(req1));
    assert(d_direct_http_on_data(&circ, &conn, &c6) == 0);
    g_captured[g_captured_len] = '\0';
    assert(g_end_cells == 1 && g_last_end_reason == REASON_DONE);
    assert(strstr((char*)g_captured, custom_body) != NULL);
    assert(g_tor_visitor_hits == hits_before + 1);
    remove(tmp_html_path);

    printf("ALL DIRECT STATIC HTTP C TESTS PASSED!\n");
    return 0;
}
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "proj"
        shutil.copytree(ROOT / "main", work / "main")
        comp = work / "components" / "minitor"
        fetch_upstream_minitor(comp)

        # 1. Verify ESP32 patch applies cleanly
        r1 = subprocess.run(
            [sys.executable, str(work / "main" / "patch_minitor.py"), "--fs-prefix=/spiffs/"],
            cwd=work, capture_output=True, text=True
        )
        print("ESP32 patch:", r1.returncode, r1.stdout.strip(), r1.stderr.strip())
        assert r1.returncode == 0, f"ESP32 patch failed: {r1.stderr}"

        # Verify patched C code syntax & extract direct HTTP block
        onion_c = (comp / "src" / "onion_service.c").read_text(encoding="utf-8")
        svc_h = (comp / "include" / "minitor_service.h").read_text(encoding="utf-8")
        rev_c = (comp / "src" / "models" / "revision_counter.c").read_text(encoding="utf-8")
        const_h = (comp / "h" / "constants.h").read_text(encoding="utf-8")
        port_h = (comp / "h" / "port.h").read_text(encoding="utf-8")
        core_c = (comp / "src" / "core.c").read_text(encoding="utf-8")
        assert "v_minitor_set_static_html" in svc_h
        assert "d_direct_http_on_data" in onion_c
        assert "g_tor_hsdir_sent > 0" in onion_c
        assert "time( NULL )" in rev_c
        assert '#define MINITOR_TAG "ESPTOR"' in const_h
        assert "#define MINITOR_LOG ESP_LOGI" in port_h
        assert 'status %d target %d' not in core_c
        assert 'handshake status %d' not in core_c
        assert 'Starting core' not in core_c

        # 2. Verify POSIX patch applies cleanly from fresh upstream
        shutil.rmtree(comp)
        fetch_upstream_minitor(comp)
        r2 = subprocess.run(
            [sys.executable, str(work / "main" / "patch_minitor.py"), "--fs-prefix=/tmp/t/", "--posix"],
            cwd=work, capture_output=True, text=True
        )
        print("POSIX patch:", r2.returncode, r2.stdout.strip(), r2.stderr.strip())
        assert r2.returncode == 0, f"POSIX patch failed: {r2.stderr}"

        # 3. Compile & run C unit tests if a C compiler is available
        cc = find_c_compiler()
        if cc:
            block = extract_direct_http_block(onion_c)
            harness_c = Path(tmp) / "harness.c"
            harness_exe = Path(tmp) / ("harness.exe" if os.name == "nt" else "harness")
            harness_c.write_text(HARNESS_TEMPLATE.replace("__DIRECT_HTTP_CODE__", block), encoding="utf-8")
            env = os.environ.copy()
            # Ensure rust-mingw self-contained linker/libs work if using self-contained gcc
            rc = subprocess.run([cc, "-O2", "-Wall", "-Wextra", str(harness_c), "-o", str(harness_exe)],
                                capture_output=True, text=True, env=env)
            print("C compile:", rc.returncode, rc.stderr.strip())
            if rc.returncode == 0:
                rr = subprocess.run([str(harness_exe)], capture_output=True, text=True)
                print("C test run:", rr.returncode, rr.stdout.strip(), rr.stderr.strip())
                assert rr.returncode == 0
            else:
                print("Note: self-contained gcc needs sysroot libs; trying static syntax check only.")
                rc2 = subprocess.run([cc, "-fsyntax-only", "-Wall", str(harness_c)], capture_output=True, text=True)
                print("C syntax check:", rc2.returncode, rc2.stderr.strip())
                assert rc2.returncode == 0
        else:
            print("No host C compiler found; patch verification completed.")


if __name__ == "__main__":
    main()
