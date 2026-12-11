#!/usr/bin/env python3
"""Apply Minitor v3 patches (microdesc.z, Streaming Top-K, Single-Guard, Tor 2026 EDLink).

Strictly verifies every anchor before writing; fails closed on source drift.
Works identically for ESP32 firmware builds (--fs-prefix=/spiffs/) and
POSIX host/live Tor 2026 integration tests (--fs-prefix=/tmp/minitor_live/).
"""
import argparse
import shutil
import sys
from pathlib import Path


def replace_exact(text: str, old: str, new: str, label: str) -> str:
    if new in text:
        return text  # Already applied (idempotent)
    if old not in text:
        raise RuntimeError(f"Patch anchor NOT FOUND for [{label}]")
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Patch anchor matched {count} times (expected 1) for [{label}]")
    return text.replace(old, new, 1)


def patch_file(path: Path, edits):
    original = path.read_text(encoding="utf-8")
    updated = original
    for old, new, label in edits:
        updated = replace_exact(updated, old, new, f"{path.name}: {label}")
    if updated != original:
        path.write_text(updated, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fs-prefix", default="/spiffs/", help="FILESYSTEM_PREFIX (must end with /)")
    parser.add_argument("--posix", action="store_true", help="Skip ESP32-only port.c stack patch")
    args = parser.parse_args()

    fs_prefix = args.fs_prefix
    if not fs_prefix.endswith("/"):
        fs_prefix += "/"

    project = Path.cwd()
    assets = Path(__file__).resolve().parent
    comp = project / "components/minitor"

    if not (comp / "src/consensus.c").exists():
        raise RuntimeError(f"Minitor component not found at {comp}")

    # 1. Install v3 headers, config, and consensus_v3.c
    (comp / "include").mkdir(exist_ok=True)
    shutil.copyfile(assets / "minitor_fetch_config.h", comp / "include/minitor_fetch_config.h")
    shutil.copyfile(assets / "minitor_inflate.h", comp / "include/minitor_inflate.h")
    shutil.copyfile(assets / "consensus_v3.c", comp / "src/consensus.c")
    shutil.copyfile(assets / "minitor_config.c", comp / "src/config.c")

    # 2. Patch include/config.h (FILESYSTEM_PREFIX)
    cfg_path = comp / "include/config.h"
    cfg_txt = cfg_path.read_text(encoding="utf-8")
    if 'FILESYSTEM_PREFIX "/sdcard/"' in cfg_txt:
        cfg_txt = cfg_txt.replace('FILESYSTEM_PREFIX "/sdcard/"', f'FILESYSTEM_PREFIX "{fs_prefix}"')
    elif 'FILESYSTEM_PREFIX "/spiffs/"' in cfg_txt and fs_prefix != "/spiffs/":
        cfg_txt = cfg_txt.replace('FILESYSTEM_PREFIX "/spiffs/"', f'FILESYSTEM_PREFIX "{fs_prefix}"')
    cfg_path.write_text(cfg_txt, encoding="utf-8")

    # 2b. Rebrand log tag to ESPTOR & switch MINITOR_LOG from ESP_LOGE -> ESP_LOGI
    patch_file(comp / "h/constants.h", [
        ('#define MINITOR_TAG "MINITOR"', '#define MINITOR_TAG "ESPTOR"', "rebrand MINITOR_TAG to ESPTOR"),
    ])
    patch_file(comp / "h/port.h", [
        ("#define MINITOR_LOG ESP_LOGE", "#define MINITOR_LOG ESP_LOGI", "log normal messages as INFO instead of red ERROR"),
    ])

    # 3. Patch src/minitor.c: Phase 1 (Bootstrap) -> Phase 2 (Core Daemon + TLS) RAM separation
    patch_file(comp / "src/minitor.c", [
        (
            '  MINITOR_LOG( MINITOR_TAG, "Starting fetch" );\n',
            "  /* silenced: starting_fetch */\n",
            "silence Starting fetch log"
        ),
        (
            "  b_create_core_task( &core_task );\n",
            "  /* v3: defer core_task launch until after Phase 1 bootstrap frees RAM */\n",
            "defer core_task creation"
        ),
        (
            "  MINITOR_TIMER_RESET_BLOCKING( keepalive_timer );\n",
            "  MINITOR_TIMER_STOP_BLOCKING( keepalive_timer );\n",
            "stop keepalive_timer during bootstrap"
        ),
        (
            "  MINITOR_TIMER_RESET_BLOCKING( timeout_timer );\n",
            "  MINITOR_TIMER_STOP_BLOCKING( timeout_timer );\n",
            "stop timeout_timer during bootstrap"
        ),
        (
            "  // fetch network consensus\n"
            "  while ( d_fetch_consensus_info() < 0 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Fetch failed, retrying\" );\n"
            "  }\n"
            "\n"
            "  return 0;",
            "  // fetch network consensus (Phase 1: all temporary buffers freed before Phase 2)\n"
            "  while ( d_fetch_consensus_info() < 0 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Fetch failed, retrying\" );\n"
            "  }\n"
            "\n"
            "  /* Phase 2: start core daemon and timers now that bootstrap memory is freed */\n"
            "  b_create_core_task( &core_task );\n"
            "  MINITOR_TIMER_RESET_BLOCKING( keepalive_timer );\n"
            "  MINITOR_TIMER_RESET_BLOCKING( timeout_timer );\n"
            "\n"
            "  return 0;",
            "start core_task and timers after consensus fetch"
        ),
    ])

    # 4. Patch h/models/relay.h and src/models/relay.c (Single-Guard Pinning + zero-div guard + bounded loop)
    patch_file(comp / "h/models/relay.h", [
        (
            "int d_finalize_staged_relay_lists();\n",
            "int d_finalize_staged_relay_lists();\nvoid v_reset_primary_guard(void);\n",
            "declare v_reset_primary_guard"
        ),
    ])

    patch_file(comp / "src/models/relay.c", [
        (
            "uint32_t staging_fast_relay_count = 0;\n",
            "uint32_t staging_fast_relay_count = 0;\n"
            "static OnionRelay g_primary_guard;\n"
            "static bool g_has_primary_guard = false;\n\n"
            "void v_reset_primary_guard(void)\n"
            "{\n"
            "  g_has_primary_guard = false;\n"
            "}\n",
            "add primary guard cache"
        ),
        (
            "  int rand = MINITOR_RANDOM() % count;\n",
            "  if ( count <= 0 ) return NULL;\n"
            "  int rand = (int)( (uint32_t)MINITOR_RANDOM() % (uint32_t)count );\n",
            "zero-divide guard"
        ),
        (
            "OnionRelay* px_get_random_fast_relay( bool want_guard, DoublyLinkedOnionRelayList* relay_list, uint8_t* exclude_start, uint8_t* exclude_end )\n"
            "{\n"
            "  OnionRelay* fast_relay = NULL;\n"
            "  DoublyLinkedOnionRelay* db_relay;\n"
            "\n"
            "  do\n"
            "  {",
            "OnionRelay* px_get_random_fast_relay( bool want_guard, DoublyLinkedOnionRelayList* relay_list, uint8_t* exclude_start, uint8_t* exclude_end )\n"
            "{\n"
            "  OnionRelay* fast_relay = NULL;\n"
            "  DoublyLinkedOnionRelay* db_relay;\n"
            "  int attempts = 0;\n"
            "\n"
            "  /* Single-Guard TLS Multiplexing: reuse one pinned Guard across all circuits */\n"
            "  if ( want_guard == true && g_has_primary_guard == true )\n"
            "  {\n"
            "    bool excluded = false;\n"
            "    if ( ( exclude_start != NULL && memcmp( g_primary_guard.identity, exclude_start, ID_LENGTH ) == 0 ) ||\n"
            "         ( exclude_end != NULL && memcmp( g_primary_guard.identity, exclude_end, ID_LENGTH ) == 0 ) )\n"
            "    {\n"
            "      excluded = true;\n"
            "    }\n"
            "    if ( !excluded && relay_list != NULL )\n"
            "    {\n"
            "      db_relay = relay_list->head;\n"
            "      while ( db_relay != NULL )\n"
            "      {\n"
            "        if ( memcmp( db_relay->relay->identity, g_primary_guard.identity, ID_LENGTH ) == 0 ) { excluded = true; break; }\n"
            "        db_relay = db_relay->next;\n"
            "      }\n"
            "    }\n"
            "    if ( !excluded )\n"
            "    {\n"
            "      fast_relay = malloc( sizeof( OnionRelay ) );\n"
            "      if ( fast_relay != NULL ) memcpy( fast_relay, &g_primary_guard, sizeof( OnionRelay ) );\n"
            "      return fast_relay;\n"
            "    }\n"
            "  }\n"
            "\n"
            "  do\n"
            "  {",
            "single-guard reuse in px_get_random_fast_relay"
        ),
        (
            "  } while( fast_relay == NULL );\n"
            "\n"
            "  return fast_relay;",
            "  } while( fast_relay == NULL && ++attempts < 128 );\n"
            "\n"
            "  if ( want_guard == true && fast_relay != NULL && g_has_primary_guard == false )\n"
            "  {\n"
            "    memcpy( &g_primary_guard, fast_relay, sizeof( OnionRelay ) );\n"
            "    g_has_primary_guard = true;\n"
            "  }\n"
            "\n"
            "  return fast_relay;",
            "pin first selected guard and bound retry loop"
        ),
    ])

    # 5. Patch src/connections.c:
    #    - Real wolfssl/internal.h + no KeepArrays (saves handshake RAM)
    #    - Fix UAF in v_connections_daemon when cleaning up POLLERR/POLLHUP
    #    - Fix EOF POLLIN spin loop + remove dl_connection log spam
    #    - Fix 1-byte bool ready queue dequeue stack smash (use uintptr_t)
    #    - Guard 10s connect/TLS timeout + primary guard reset on fail/close
    patch_file(comp / "src/connections.c", [
        (
            '#include "../h/wolfssl_internal.h"\n',
            '#include "wolfssl/internal.h"\n',
            "use real wolfssl/internal.h matching compiled wolfSSL struct layout"
        ),
        (
            'static const char* CONN_TAG = "CONNECTIONS DAEMON";\n',
            'static const char* CONN_TAG = "ESPTOR";\n',
            "rebrand CONN_TAG to ESPTOR"
        ),
        (
            '  MINITOR_LOG( CONN_TAG, "made poll task" );\n',
            "  /* silenced: made_poll_task */\n",
            "silence made poll task log"
        ),
        (
            '  MINITOR_LOG( CONN_TAG, "Starting handshake" );\n',
            "  {\n"
            "    struct timeval tv_zero = { .tv_sec = 0, .tv_usec = 0 };\n"
            "    struct timeval tv_snd = { .tv_sec = 30, .tv_usec = 0 };\n"
            "#if defined(IPPROTO_TCP) && defined(TCP_NODELAY)\n"
            "    int one = 1;\n"
            "    setsockopt( sock_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof( one ) );\n"
            "#endif\n"
            "    setsockopt( sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv_zero, sizeof( tv_zero ) );\n"
            "    setsockopt( sock_fd, SOL_SOCKET, SO_SNDTIMEO, &tv_snd, sizeof( tv_snd ) );\n"
            "  }\n"
            "  /* silenced: starting_handshake */\n",
            "set TCP_NODELAY, clear SO_RCVTIMEO, 30s SO_SNDTIMEO, and silence Starting handshake"
        ),
        (
            "  if ( dl_connection->is_or == 1 )\n"
            "  {\n"
            "    onion_message = malloc( sizeof( OnionMessage ) );",
            "  if ( dl_connection->is_or == 1 )\n"
            "  {\n"
            "    v_reset_primary_guard();\n"
            "    onion_message = malloc( sizeof( OnionMessage ) );",
            "reset primary guard on OR connection close"
        ),
        (
            "      wc_FreeRsaKey( &dl_connection->initiator_rsa_auth_key );\n",
            "      /* client link handshake does not generate unused RSA auth key */\n",
            "skip freeing uninitialized initiator_rsa_auth_key"
        ),
        (
            "  connections_poll[dl_connection->poll_index].fd = -1;\n",
            "  if ( dl_connection->is_or == 1 ) connections_poll[dl_connection->poll_index].fd = -1;\n",
            "only clear connections_poll slot for OR connections (prevents local HTTP close from killing Guard poll slot 0)"
        ),
        (
            "  int count;\n"
            "  bool ready = true;\n"
            "\n"
            "  while ( 1 )\n"
            "  {\n"
            "    count = MINITOR_POLL( connections_poll, 16 );\n"
            "\n"
            "    if ( count > 0 )\n"
            "    {\n"
            "      MINITOR_ENQUEUE_BLOCKING( connections_task_queue, (void*)(&ready) );\n"
            "      MINITOR_DEQUEUE_BLOCKING( poll_task_queue, &ready );\n"
            "    }\n"
            "\n"
            "    // if false was on queue we need to delete ourself\n"
            "    if ( ready == false )",
            "  int count;\n"
            "  uintptr_t ready = 1;\n"
            "\n"
            "  while ( 1 )\n"
            "  {\n"
            "    count = MINITOR_POLL( connections_poll, 16 );\n"
            "\n"
            "    if ( count > 0 )\n"
            "    {\n"
            "      ready = 1;\n"
            "      MINITOR_ENQUEUE_BLOCKING( connections_task_queue, (void*)(&ready) );\n"
            "      MINITOR_DEQUEUE_BLOCKING( poll_task_queue, &ready );\n"
            "    }\n"
            "\n"
            "    // if 0 was on queue we need to delete ourself\n"
            "    if ( ready == 0 )",
            "fix 1-byte bool ready stack smash in v_poll_daemon"
        ),
        (
            "  bool ready;\n"
            "  bool read_success;",
            "  uintptr_t ready = 0;\n"
            "  bool read_success;",
            "fix 1-byte bool ready stack smash in v_connections_daemon"
        ),
        (
            "    if ( ready == false )\n"
            "    {\n"
            "      //MINITOR_RESTART_POLL();\n"
            "      continue;\n"
            "    }",
            "    if ( ready == 0 )\n"
            "    {\n"
            "      continue;\n"
            "    }",
            "check uintptr_t ready == 0 in v_connections_daemon"
        ),
        (
            "    while ( dl_connection != NULL )\n"
            "    {\n"
            "      MINITOR_LOG( CONN_TAG, \"dl_connection %p\", dl_connection );\n"
            "      MINITOR_LOG( CONN_TAG, \"dl_connection->next %p\", dl_connection->next );\n"
            "\n"
            "      if ( dl_connection->is_or == 1 )\n"
            "      {\n"
            "        if ( ( connections_poll[dl_connection->poll_index].revents & POLLERR ) != 0 || ( connections_poll[dl_connection->poll_index].revents & POLLHUP ) != 0 )\n"
            "        {\n"
            "          // MUTEX TAKE\n"
            "          MINITOR_MUTEX_TAKE_BLOCKING( connection_access_mutex[dl_connection->mutex_index] );\n"
            "\n"
            "          v_cleanup_connection_in_lock( dl_connection );\n"
            "\n"
            "          MINITOR_MUTEX_GIVE( connection_access_mutex[dl_connection->mutex_index] );\n"
            "          // MUTEX GIVE\n"
            "        }\n"
            "        else if\n"
            "        (\n"
            "          ( connections_poll[dl_connection->poll_index].revents & connections_poll[dl_connection->poll_index].events ) != 0 ||\n"
            "          ( dl_connection->is_or == 1 && wolfSSL_pending( dl_connection->ssl ) > 0 )\n"
            "        )\n"
            "        {\n"
            "          ready_connids[i] = dl_connection->conn_id;\n"
            "          i++;\n"
            "        }\n"
            "      }\n"
            "\n"
            "      dl_connection = dl_connection->next;\n"
            "    }",
            "    while ( dl_connection != NULL )\n"
            "    {\n"
            "      tmp_connection = dl_connection->next;\n"
            "      if ( dl_connection->is_or == 1 )\n"
            "      {\n"
            "        if ( ( connections_poll[dl_connection->poll_index].revents & ( POLLERR | POLLHUP | POLLNVAL ) ) != 0 )\n"
            "        {\n"
            "          int midx = dl_connection->mutex_index;\n"
            "          MINITOR_MUTEX_TAKE_BLOCKING( connection_access_mutex[midx] );\n"
            "          v_cleanup_connection_in_lock( dl_connection );\n"
            "          MINITOR_MUTEX_GIVE( connection_access_mutex[midx] );\n"
            "        }\n"
            "        else if\n"
            "        (\n"
            "          ( connections_poll[dl_connection->poll_index].revents & connections_poll[dl_connection->poll_index].events ) != 0 ||\n"
            "          ( wolfSSL_pending( dl_connection->ssl ) > 0 )\n"
            "        )\n"
            "        {\n"
            "          ready_connids[i] = dl_connection->conn_id;\n"
            "          i++;\n"
            "        }\n"
            "      }\n"
            "      dl_connection = tmp_connection;\n"
            "    }",
            "fix use-after-free on dl_connection->next & mutex_index in v_connections_daemon"
        ),
        (
            "      // read until there's nothing left to read\n"
            "      while ( 1 )\n"
            "      {",
            "      // read until there's nothing left to read\n"
            "      int first_read = 1;\n"
            "      while ( 1 )\n"
            "      {",
            "track first_read per poll wakeup to distinguish EOF from drained buffer"
        ),
        (
            "        // check if our ready connection can still be read\n"
            "        if ( MINITOR_GET_READABLE( ready_connection->sock_fd, &readable_bytes ) < 0 )\n"
            "        {\n"
            "          MINITOR_MUTEX_GIVE( access_mutex );\n"
            "          // MUTEX GIVE\n"
            "\n"
            "          break;\n"
            "        }\n"
            "\n"
            "        // check pending in case it's no longer on the fd\n"
            "        if ( ready_connection->is_or == 1 && ( readable_bytes < CELL_LEN && ( ready_connection->status != CONNECTION_WANT_CERTS || readable_bytes <= 0 ) ) )\n"
            "        {\n"
            "          readable_bytes += wolfSSL_pending( ready_connection->ssl );\n"
            "        }\n"
            "\n"
            "        // if we don't have enough bytes to read to make a cell, give up\n"
            "        if (\n"
            "          ( ready_connection->is_or == 0 && readable_bytes <= 0 ) ||\n"
            "          ( ready_connection->is_or == 1 && ( readable_bytes < CELL_LEN && ( ready_connection->status != CONNECTION_WANT_CERTS || readable_bytes <= 0 ) ) )\n"
            "        )\n"
            "        {\n"
            "          MINITOR_MUTEX_GIVE( access_mutex );\n"
            "          // MUTEX GIVE\n"
            "\n"
            "          break;\n"
            "        }",
            "        /* Check wolfSSL_pending -> ioctl(FIONREAD) -> fallback recv(MSG_PEEK|MSG_DONTWAIT) for ESP-IDF lwIP safety */\n"
            "        {\n"
            "          int ssl_pend = ( ready_connection->is_or == 1 ) ? wolfSSL_pending( ready_connection->ssl ) : 0;\n"
            "          readable_bytes = ssl_pend;\n"
            "          if ( readable_bytes == 0 )\n"
            "          {\n"
            "            int ioctl_bytes = 0;\n"
            "            if ( MINITOR_GET_READABLE( ready_connection->sock_fd, &ioctl_bytes ) >= 0 )\n"
            "            {\n"
            "              readable_bytes = ioctl_bytes;\n"
            "            }\n"
            "            else\n"
            "            {\n"
            "              uint8_t peek_buf[8];\n"
            "              int peek_rc = (int)recv( ready_connection->sock_fd, peek_buf, sizeof(peek_buf), MSG_PEEK | MSG_DONTWAIT );\n"
            "              readable_bytes = ( peek_rc >= 0 ) ? peek_rc : -1;\n"
            "            }\n"
            "          }\n"
            "          if ( readable_bytes < 0 || ( !first_read && readable_bytes == 0 ) || ( ready_connection->is_or == 0 && readable_bytes <= 0 ) )\n"
            "          {\n"
            "            MINITOR_MUTEX_GIVE( access_mutex );\n"
            "            break;\n"
            "          }\n"
            "        }\n"
            "        first_read = 0;",
            "replace broken ESP-IDF ioctl(FIONREAD) with wolfSSL_pending + FIONREAD + MSG_PEEK|MSG_DONTWAIT fallback"
        ),
        (
            "    ready = true;\n"
            "    MINITOR_ENQUEUE_BLOCKING( poll_task_queue, (void*)(&ready) );",
            "    ready = 1;\n"
            "    MINITOR_ENQUEUE_BLOCKING( poll_task_queue, (void*)(&ready) );",
            "enqueue uintptr_t ready = 1 to poll_task_queue"
        ),
        (
            "  int sock_fd;\n"
            "  bool ready;\n"
            "  struct sockaddr_in dest_addr;",
            "  int sock_fd;\n"
            "  uintptr_t ready = 0;\n"
            "  struct sockaddr_in dest_addr;",
            "fix 1-byte bool ready stack smash in px_create_or_connection"
        ),
        (
            "  if ( connect( sock_fd, (struct sockaddr*)&dest_addr , sizeof( dest_addr ) ) != 0 )\n"
            "  {\n"
            "    MINITOR_LOG( CONN_TAG, \"Failed to connect socket, errno: %d\", errno );\n"
            "\n"
            "    close( sock_fd );\n"
            "\n"
            "    return NULL;\n"
            "  }",
            "  {\n"
            "    struct timeval tv_conn = { .tv_sec = 10, .tv_usec = 0 };\n"
            "    setsockopt( sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv_conn, sizeof( tv_conn ) );\n"
            "    setsockopt( sock_fd, SOL_SOCKET, SO_SNDTIMEO, &tv_conn, sizeof( tv_conn ) );\n"
            "  }\n"
            "  if ( connect( sock_fd, (struct sockaddr*)&dest_addr , sizeof( dest_addr ) ) != 0 )\n"
            "  {\n"
            "    MINITOR_LOG( CONN_TAG, \"Failed to connect socket, errno: %d\", errno );\n"
            "    v_reset_primary_guard();\n"
            "    close( sock_fd );\n"
            "    return NULL;\n"
            "  }",
            "add 10s Guard connect/TLS timeout"
        ),
        (
            "  wolfSSL_KeepArrays( ssl );\n",
            "  /* v3: no KeepArrays needed for Tor client handshake; frees TLS handshake RAM immediately */\n",
            "remove wolfSSL_KeepArrays to save RAM"
        ),
        (
            "    ready = false;\n"
            "\n"
            "    MINITOR_ENQUEUE_BLOCKING( connections_task_queue, (void*)(&ready) );",
            "    ready = 0;\n"
            "    MINITOR_ENQUEUE_BLOCKING( connections_task_queue, (void*)(&ready) );",
            "enqueue uintptr_t ready = 0 to connections_task_queue"
        ),
        (
            "clean_ssl:\n"
            "  wolfSSL_shutdown( ssl );",
            "clean_ssl:\n"
            "  v_reset_primary_guard();\n"
            "  wolfSSL_shutdown( ssl );",
            "reset primary guard on TLS handshake fail"
        ),
        (
            "    MINITOR_ENQUEUE_BLOCKING( core_task_queue, (void*)(&onion_message) );\n"
            "\n"
            "    if ( ( (ServiceTcpTraffic*)onion_message->data )->length == 0 )\n"
            "    {\n"
            "      MINITOR_TASK_DELETE( NULL );\n"
            "    }",
            "    int data_len = ( (ServiceTcpTraffic*)onion_message->data )->length;\n"
            "    MINITOR_ENQUEUE_BLOCKING( core_task_queue, (void*)(&onion_message) );\n"
            "    if ( data_len == 0 )\n"
            "    {\n"
            "      MINITOR_TASK_DELETE( NULL );\n"
            "    }",
            "fix use-after-free on onion_message->data->length in v_handle_local_connection"
        ),
        (
            "  MinitorTask* dummy_handle;\n",
            "  MinitorTask dummy_handle = NULL;\n",
            "fix dummy_handle pointer type in d_create_local_connection"
        ),
    ])

    # 6. Patch src/circuit.c:
    #    - Real wolfssl/internal.h
    #    - Standard Tor 2026 client link handshake (VERSIONS + NETINFO only; NO obsolete AUTH_ONE or RSA keygen!)
    #    - Fix 64-bit time() overwrite into 32-bit netinfo.time
    #    - Add Tor 2026 EDLink (type 3, 32-byte Ed25519 ID) to EXTEND2
    patch_file(comp / "src/circuit.c", [
        (
            '#include "../h/wolfssl_internal.h"\n',
            '#include "wolfssl/internal.h"\n',
            "use real wolfssl/internal.h matching compiled wolfSSL struct layout"
        ),
        (
            "  // generate certs for certs cell\n"
            "  if ( d_generate_certs( &or_connection->initiator_rsa_identity_key_der_size, or_connection->initiator_rsa_identity_key_der, initiator_rsa_identity_cert_der, &initiator_rsa_identity_cert_der_size, initiator_rsa_auth_cert_der, &initiator_rsa_auth_cert_der_size, &or_connection->initiator_rsa_auth_key ) < 0 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Failed to generate rsa certificates\" );\n"
            "\n"
            "    goto fail;\n"
            "  }\n"
            "\n"
            "  // generate a certs cell of our own\n"
            "  certs_cell = malloc( CIRCID_LEN + 3 + 7 + initiator_rsa_auth_cert_der_size + initiator_rsa_identity_cert_der_size );\n"
            "\n"
            "  certs_cell->circ_id = 0;\n"
            "  certs_cell->command = CERTS;\n"
            "  certs_cell->length = 7 + initiator_rsa_auth_cert_der_size + initiator_rsa_identity_cert_der_size;\n"
            "  certs_cell->payload.certs.num_certs = 2;\n"
            "\n"
            "  working_cert = certs_cell->payload.certs.certs;\n"
            "\n"
            "  working_cert->cert_type = IDENTITY_CERT;\n"
            "  working_cert->cert_length = initiator_rsa_identity_cert_der_size;\n"
            "  memcpy( working_cert->cert, initiator_rsa_identity_cert_der, working_cert->cert_length );\n"
            "\n"
            "  working_cert = (uint8_t*)working_cert + 3 + working_cert->cert_length;\n"
            "\n"
            "  working_cert->cert_type = RSA_AUTH_CERT;\n"
            "  working_cert->cert_length = initiator_rsa_auth_cert_der_size;\n"
            "  memcpy( working_cert->cert, initiator_rsa_auth_cert_der, working_cert->cert_length );\n"
            "\n"
            "  v_networkize_variable_cell( certs_cell );\n"
            "\n"
            "  wc_Sha256Update( &or_connection->initiator_sha, (uint8_t*)certs_cell, CIRCID_LEN + 3 + 7 + initiator_rsa_auth_cert_der_size + initiator_rsa_identity_cert_der_size );\n"
            "\n"
            "  wolf_succ = wolfSSL_send( or_connection->ssl, (uint8_t*)certs_cell, CIRCID_LEN + 3 + 7 + initiator_rsa_auth_cert_der_size + initiator_rsa_identity_cert_der_size, 0 );\n"
            "\n"
            "  free( certs_cell );\n"
            "\n"
            "  if ( wolf_succ <= 0 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Failed to send certs cell, error code: %d\", wolfSSL_get_error( or_connection->ssl, wolf_succ ) );\n"
            "\n"
            "    goto fail_certs;\n"
            "  }\n"
            "\n"
            "  free( initiator_rsa_identity_cert_der );\n"
            "  free( initiator_rsa_auth_cert_der );\n"
            "\n"
            "  return 0;",
            "  /* Tor client/onion service link handshake (tor-spec 4.1): send VERSIONS only, skip relay CERTS/RSA keygen! */\n"
            "  free( initiator_rsa_identity_cert_der );\n"
            "  free( initiator_rsa_auth_cert_der );\n"
            "  return 0;",
            "skip unnecessary client RSA keygen & CERTS cell in d_start_v3_handshake"
        ),
        (
            "int d_process_challenge( DlConnection* or_connection, CellVariable* challenge_cell, int length )\n"
            "{\n"
            "  int ret = 0;\n"
            "  CellVariable* authenticate_cell;\n"
            "  WC_RNG rng;\n"
            "  wc_Sha256 reusable_sha;\n"
            "  unsigned char reusable_sha_sum[WC_SHA256_DIGEST_SIZE];\n"
            "  WOLFSSL_X509* peer_cert;\n"
            "  Hmac tls_secrets_hmac;\n"
            "  int wolf_succ;\n"
            "  uint8_t* tmp_cert_buf;\n"
            "  int tmp_cert_len;\n"
            "  uint8_t client_random[32];\n"
            "  uint8_t server_random[32];\n"
            "\n"
            "  wc_InitRng( &rng );\n"
            "  wc_InitSha256( &reusable_sha );\n"
            "\n"
            "  wc_Sha256Update( &or_connection->responder_sha, (uint8_t*)challenge_cell, length );\n"
            "\n"
            "  peer_cert = wolfSSL_get_peer_certificate( or_connection->ssl );\n"
            "\n"
            "  if ( peer_cert == NULL )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Failed get peer cert\" );\n"
            "\n"
            "    ret = -1;\n"
            "    goto finish;\n"
            "  }\n"
            "\n"
            "  // VARIABLE_CELL_HEADER_SIZE, 4 for the auth_type and auth_length and 352 for the auth body\n"
            "  authenticate_cell = malloc( VARIABLE_CELL_HEADER_SIZE + 4 + 352 );\n"
            "\n"
            "  // generate answer for auth challenge\n"
            "  authenticate_cell->circ_id = 0;\n"
            "  authenticate_cell->command = AUTHENTICATE;\n"
            "  authenticate_cell->length = 4 + 352;\n"
            "\n"
            "  authenticate_cell->payload.authenticate.auth_type = AUTH_ONE;\n"
            "  authenticate_cell->payload.authenticate.auth_length = 352;\n"
            "\n"
            "  // fill in type\n"
            "  memcpy( authenticate_cell->payload.authenticate.auth_1.type, AUTH_ONE_TYPE_STRING, 8 );\n"
            "\n"
            "  // create the hash of the clients identity key and fill the authenticate cell with it\n"
            "  wc_Sha256Update( &reusable_sha, or_connection->initiator_rsa_identity_key_der, or_connection->initiator_rsa_identity_key_der_size );\n"
            "  wc_Sha256Final( &reusable_sha, reusable_sha_sum );\n"
            "  memcpy( authenticate_cell->payload.authenticate.auth_1.client_id, reusable_sha_sum, 32 );\n"
            "\n"
            "  // create the hash of the server's identity key and fill the authenticate cell with it\n"
            "  wc_Sha256Update( &reusable_sha, or_connection->responder_rsa_identity_key_der, or_connection->responder_rsa_identity_key_der_size );\n"
            "  wc_Sha256Final( &reusable_sha, reusable_sha_sum );\n"
            "  memcpy( authenticate_cell->payload.authenticate.auth_1.server_id, reusable_sha_sum, 32 );\n"
            "\n"
            "  // create the hash of all server cells so far and fill the authenticate cell with it\n"
            "  wc_Sha256Final( &or_connection->responder_sha, reusable_sha_sum );\n"
            "  memcpy( authenticate_cell->payload.authenticate.auth_1.server_log, reusable_sha_sum, 32 );\n"
            "\n"
            "  // create the hash of all cilent cells so far and fill the authenticate cell with it\n"
            "  wc_Sha256Final( &or_connection->initiator_sha, reusable_sha_sum );\n"
            "  memcpy( authenticate_cell->payload.authenticate.auth_1.client_log, reusable_sha_sum, 32 );\n"
            "\n"
            "  // create a sha hash of the tls cert and copy it in\n"
            "  tmp_cert_buf = wolfSSL_X509_get_der( peer_cert, &tmp_cert_len );\n"
            "\n"
            "  MINITOR_LOG( MINITOR_TAG, \"der memcmp %d %d %d\", memcmp( tmp_cert_buf, peer_cert->derCert->buffer, tmp_cert_len ), tmp_cert_len, peer_cert->derCert->length );\n"
            "\n"
            "  wc_Sha256Update( &reusable_sha, tmp_cert_buf, tmp_cert_len );\n"
            "  wc_Sha256Final( &reusable_sha, reusable_sha_sum );\n"
            "  memcpy( authenticate_cell->payload.authenticate.auth_1.server_cert, reusable_sha_sum, 32 );\n"
            "\n"
            "  MINITOR_LOG( MINITOR_TAG, \"master memcmp %d %d %d\", memcmp( or_connection->master_secret, or_connection->ssl->arrays->masterSecret, SECRET_LEN ), SECRET_LEN, sizeof( or_connection->master_secret ) );\n"
            "\n"
            "  // set the hmac key to the master secret that was negotiated\n"
            "  //wc_HmacSetKey( &tls_secrets_hmac, WC_SHA256, or_connection->master_secret, sizeof( or_connection->master_secret ) );\n"
            "  wc_HmacSetKey( &tls_secrets_hmac, WC_SHA256, or_connection->ssl->arrays->masterSecret, sizeof( or_connection->master_secret ) );\n"
            "\n"
            "  // update the hmac\n"
            "  wolfSSL_get_client_random( or_connection->ssl, client_random, sizeof( client_random ) );\n"
            "  wolfSSL_get_server_random( or_connection->ssl, server_random, sizeof( server_random ) );\n"
            "\n"
            "  MINITOR_LOG( MINITOR_TAG, \"client_random memcmp %d\", memcmp( client_random, or_connection->ssl->arrays->clientRandom, 32 ) );\n"
            "  MINITOR_LOG( MINITOR_TAG, \"server_random memcmp %d\", memcmp( server_random, or_connection->ssl->arrays->serverRandom, 32 ) );\n"
            "\n"
            "  wc_HmacUpdate( &tls_secrets_hmac, client_random, sizeof( client_random ) );\n"
            "  wc_HmacUpdate( &tls_secrets_hmac, server_random, sizeof( server_random ) );\n"
            "  wc_HmacUpdate( &tls_secrets_hmac, (unsigned char*)\"Tor V3 handshake TLS cross-certification\", strlen( \"Tor V3 handshake TLS cross-certification\" ) + 1 );\n"
            "  // finalize the hmac\n"
            "  wc_HmacFinal( &tls_secrets_hmac, reusable_sha_sum );\n"
            "  wc_HmacFree( &tls_secrets_hmac );\n"
            "  // free the temporary arrays\n"
            "  wolfSSL_FreeArrays( or_connection->ssl );\n"
            "\n"
            "  MINITOR_FILL_RANDOM( or_connection->master_secret, sizeof( or_connection->master_secret ) );\n"
            "\n"
            "  // copy the tls secrets digest in\n"
            "  memcpy( authenticate_cell->payload.authenticate.auth_1.tls_secrets, reusable_sha_sum, 32 );\n"
            "\n"
            "  // fill the rand array\n"
            "  wc_RNG_GenerateBlock( &rng, authenticate_cell->payload.authenticate.auth_1.rand, 24 );\n"
            "  // create the signature, exlucde the signature part of the structure\n"
            "  wc_Sha256Update( &reusable_sha, &(authenticate_cell->payload.authenticate.auth_1), sizeof( AuthenticationOne ) - 128 );\n"
            "  wc_Sha256Final( &reusable_sha, reusable_sha_sum );\n"
            "\n"
            "  wc_RsaSSL_Sign( reusable_sha_sum, 32, authenticate_cell->payload.authenticate.auth_1.signature, 128, &or_connection->initiator_rsa_auth_key, &rng );\n"
            "\n"
            "  v_networkize_variable_cell( authenticate_cell );\n"
            "\n"
            "  wolf_succ = wolfSSL_send( or_connection->ssl, (uint8_t*)authenticate_cell, VARIABLE_CELL_HEADER_SIZE + 4 + 352, 0 );\n"
            "\n"
            "  free( authenticate_cell );\n"
            "\n"
            "  if ( wolf_succ <= 0 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Failed to send authenticate cell, error code: %d\", wolfSSL_get_error( or_connection->ssl, wolf_succ ) );\n"
            "\n"
            "    ret = -1;\n"
            "  }\n"
            "\n"
            "finish:\n"
            "  wolfSSL_X509_free( peer_cert );\n"
            "\n"
            "  wc_Sha256Free( &reusable_sha );\n"
            "\n"
            "  // I need to free this in the fail states of the other steps of the handshake\n"
            "  if ( ret == 0 )\n"
            "  {\n"
            "    free( or_connection->responder_rsa_identity_key_der );\n"
            "    free( or_connection->initiator_rsa_identity_key_der );\n"
            "\n"
            "    wc_FreeRsaKey( &or_connection->initiator_rsa_auth_key );\n"
            "\n"
            "    wc_Sha256Free( &or_connection->responder_sha );\n"
            "    wc_Sha256Free( &or_connection->initiator_sha );\n"
            "\n"
            "    wc_FreeRng( &rng );\n"
            "  }\n"
            "\n"
            "  return ret;\n"
            "}",
            "int d_process_challenge( DlConnection* or_connection, CellVariable* challenge_cell, int length )\n"
            "{\n"
            "  /* Tor 2026 (LinkAuth=3) rejects obsolete AUTH_ONE; clients/onion services MUST NOT send AUTHENTICATE */\n"
            "  (void)challenge_cell;\n"
            "  (void)length;\n"
            "  free( or_connection->responder_rsa_identity_key_der );\n"
            "  or_connection->responder_rsa_identity_key_der = NULL;\n"
            "  free( or_connection->initiator_rsa_identity_key_der );\n"
            "  or_connection->initiator_rsa_identity_key_der = NULL;\n"
            "  wc_Sha256Free( &or_connection->responder_sha );\n"
            "  wc_Sha256Free( &or_connection->initiator_sha );\n"
            "  return 0;\n"
            "}",
            "ignore AUTH_CHALLENGE as standard Tor client (fixes LinkAuth=3 rejection)"
        ),
        (
            "  time( &( res_netinfo_cell->payload.netinfo.time ) );\n",
            "  res_netinfo_cell->payload.netinfo.time = (uint32_t)time( NULL );\n",
            "fix 64-bit time() overwrite into 32-bit netinfo.time"
        ),
        (
            "  extend2_cell->payload.relay.length = 35 + ID_LENGTH + H_LENGTH + G_LENGTH;\n"
            "\n"
            "  // fixed header, relay header, relay body length\n"
            "  extend2_cell->length = FIXED_CELL_HEADER_SIZE + RELAY_CELL_HEADER_SIZE + extend2_cell->payload.relay.length;\n"
            "\n"
            "  extend2_cell->payload.relay.extend2.num_specifiers = 2;\n"
            "\n"
            "  working_specifier = extend2_cell->payload.relay.extend2.link_specifiers;\n"
            "\n"
            "  working_specifier->type = IPv4Link;\n"
            "  working_specifier->length = 6;\n"
            "  working_specifier->specifier[0] = (uint8_t)target_relay->relay->address;\n"
            "  working_specifier->specifier[1] = (uint8_t)(target_relay->relay->address >> 8);\n"
            "  working_specifier->specifier[2] = (uint8_t)(target_relay->relay->address >> 16);\n"
            "  working_specifier->specifier[3] = (uint8_t)(target_relay->relay->address >> 24);\n"
            "  working_specifier->specifier[4] = (uint8_t)(target_relay->relay->or_port >> 8);\n"
            "  working_specifier->specifier[5] = (uint8_t)target_relay->relay->or_port;\n"
            "\n"
            "  working_specifier = (uint8_t*)working_specifier + 2 + 6;\n"
            "\n"
            "  working_specifier->type = LEGACYLink;\n"
            "  working_specifier->length = ID_LENGTH;\n"
            "  memcpy( working_specifier->specifier, target_relay->relay->identity, ID_LENGTH );\n"
            "\n"
            "  create2 = (uint8_t*)working_specifier + 2 + ID_LENGTH;",
            "  int has_ed = 0;\n"
            "  for ( i = 0; i < H_LENGTH; i++ ) { if ( target_relay->relay->master_key[i] != 0 ) { has_ed = 1; break; } }\n"
            "  extend2_cell->payload.relay.length = 35 + (has_ed ? (2 + H_LENGTH) : 0) + ID_LENGTH + H_LENGTH + G_LENGTH;\n"
            "\n"
            "  // fixed header, relay header, relay body length\n"
            "  extend2_cell->length = FIXED_CELL_HEADER_SIZE + RELAY_CELL_HEADER_SIZE + extend2_cell->payload.relay.length;\n"
            "\n"
            "  extend2_cell->payload.relay.extend2.num_specifiers = has_ed ? 3 : 2;\n"
            "\n"
            "  working_specifier = extend2_cell->payload.relay.extend2.link_specifiers;\n"
            "\n"
            "  working_specifier->type = IPv4Link;\n"
            "  working_specifier->length = 6;\n"
            "  working_specifier->specifier[0] = (uint8_t)target_relay->relay->address;\n"
            "  working_specifier->specifier[1] = (uint8_t)(target_relay->relay->address >> 8);\n"
            "  working_specifier->specifier[2] = (uint8_t)(target_relay->relay->address >> 16);\n"
            "  working_specifier->specifier[3] = (uint8_t)(target_relay->relay->address >> 24);\n"
            "  working_specifier->specifier[4] = (uint8_t)(target_relay->relay->or_port >> 8);\n"
            "  working_specifier->specifier[5] = (uint8_t)target_relay->relay->or_port;\n"
            "\n"
            "  working_specifier = (LinkSpecifier*)((uint8_t*)working_specifier + 2 + 6);\n"
            "\n"
            "  working_specifier->type = LEGACYLink;\n"
            "  working_specifier->length = ID_LENGTH;\n"
            "  memcpy( working_specifier->specifier, target_relay->relay->identity, ID_LENGTH );\n"
            "\n"
            "  working_specifier = (LinkSpecifier*)((uint8_t*)working_specifier + 2 + ID_LENGTH);\n"
            "  if ( has_ed )\n"
            "  {\n"
            "    working_specifier->type = EDLink;\n"
            "    working_specifier->length = H_LENGTH;\n"
            "    memcpy( working_specifier->specifier, target_relay->relay->master_key, H_LENGTH );\n"
            "    working_specifier = (LinkSpecifier*)((uint8_t*)working_specifier + 2 + H_LENGTH);\n"
            "  }\n"
            "  create2 = (Create2*)working_specifier;",
            "add EDLink (type 3) to EXTEND2"
        ),
        (
            '      MINITOR_LOG( MINITOR_TAG, "version supported %d", ntohs( versions_cell->payload.versions[i] ) );\n',
            "      /* silenced: version_supported */\n",
            "silence version supported spam"
        ),
    ])

    # 6b. Patch src/cell.c: silence benign truncated-circuit unrecognized cell log & log wolfSSL error on send fail
    patch_file(comp / "src/cell.c", [
        (
            "#include <string.h>\n",
            "#include <string.h>\n#include <errno.h>\n",
            "include errno.h for send error diagnostics"
        ),
        (
            '    MINITOR_LOG( MINITOR_TAG, "Relay cell was not recognized on circuit" );\n',
            "    /* silenced: unrecognized_circuit_cell */\n",
            "silence benign trailing cell after HSDir circuit truncate"
        ),
        (
            '    MINITOR_LOG( MINITOR_TAG, "Failed to send RELAY cell" );\n',
            '    MINITOR_LOG( MINITOR_TAG, "Failed to send RELAY cell (ssl_err=%d errno=%d)", wolfSSL_get_error( or_connection->ssl, succ ), errno );\n',
            "log wolfSSL error and errno on RELAY send failure"
        ),
    ])

    # 7. Patch src/core.c: Free TLS handshake arrays, verify real HTTP 200 from HSDir, progress tracking, silence log spam, guard keepalive
    patch_file(comp / "src/core.c", [
        (
            "static const char* CORE_TAG = \"MINITOR DAEMON\";\n",
            "static const char* CORE_TAG = \"ESPTOR\";\n"
            "volatile int g_tor_guard_live = 0;\n"
            "volatile int g_tor_intro_live = 0;\n"
            "volatile int g_tor_hsdir_sent = 0;\n"
            "volatile int g_tor_hsdir_total = 16;\n"
            "volatile int g_tor_hsdir_failed = 0;\n",
            "rebrand CORE_TAG to ESPTOR and export progress counters"
        ),
        (
            "    if ( circuit->target_status == CIRCUIT_ESTABLISH_INTRO )\n"
            "    {\n"
            "      v_send_init_circuit_intro(\n"
            "        circuit->service\n"
            "      );\n"
            "    }\n",
            "    if ( circuit->target_status == CIRCUIT_ESTABLISH_INTRO )\n"
            "    {\n"
            "      if ( circuit->status == CIRCUIT_INTRO_LIVE && circuit->service->intro_live_count > 0 )\n"
            "      {\n"
            "        circuit->service->intro_live_count--;\n"
            "        g_tor_intro_live = circuit->service->intro_live_count;\n"
            "        circuit->service->hsdir_sent = 0;\n"
            "      }\n"
            "      v_send_init_circuit_intro(\n"
            "        circuit->service\n"
            "      );\n"
            "    }\n",
            "decrement intro_live_count and trigger HSDir republish when Intro circuits drop on Guard reconnect"
        ),
        (
            '    MINITOR_LOG( CORE_TAG, "Discarding circuitless cell %d", cell->circ_id );\n',
            "    /* silenced: circuitless_cell */\n",
            "silence circuitless cell noise"
        ),
        (
            '  MINITOR_LOG( CORE_TAG, "status %d target %d", working_circuit->status, working_circuit->target_status );\n',
            "  /* silenced: circuit_status */\n",
            "silence per-cell circuit status spam"
        ),
        (
            '      MINITOR_LOG( CORE_TAG, "Failed to decrypt packed cell, discarding" );\n',
            "      /* silenced: decrypt_discard */\n",
            "silence benign trailing cell decrypt discard after HSDir truncate"
        ),
        (
            '        MINITOR_LOG( CORE_TAG, "failed to get extended" );\n'
            '        MINITOR_LOG( CORE_TAG, "circ_id: %x", working_circuit->circ_id );\n'
            '        MINITOR_LOG( CORE_TAG, "command: %x relay command: %x", cell->command, cell->payload.relay.relay_command );\n',
            "        /* silenced: extend_retry */\n",
            "silence routine extend retry noise"
        ),
        (
            '    MINITOR_LOG( CORE_TAG, "conn closed status: %d target_status: %d", closed_circuits[i]->status, closed_circuits[i]->target_status );\n',
            "    /* silenced: conn_closed_status */\n",
            "silence conn closed status noise"
        ),
        (
            '        MINITOR_LOG( CORE_TAG, "timeout status: %d target_status: %d", circuit->status, circuit->target_status );\n',
            "        /* silenced: timeout_status */\n",
            "silence routine circuit timeout noise"
        ),
        (
            '  MINITOR_LOG( CORE_TAG, "handshake status %d", or_connection->status );\n',
            "  /* silenced: handshake_status */\n",
            "silence handshake step spam"
        ),
        (
            '  MINITOR_LOG( CORE_TAG, "Starting core" );\n',
            "  /* silenced: starting_core */\n",
            "silence Starting core log"
        ),
        (
            '      MINITOR_LOG( CORE_TAG, "Minitor Shutdown" );\n',
            '      MINITOR_LOG( CORE_TAG, "ESPTOR Shutdown" );\n',
            "rebrand shutdown log"
        ),
        (
            "      working_circuit->service->intro_live_count++;\n"
            "\n"
            "      if ( working_circuit->service->intro_live_count == 3 && working_circuit->service->hsdir_sent == 0 )\n"
            "      {\n",
            "      working_circuit->service->intro_live_count++;\n"
            "      g_tor_intro_live = working_circuit->service->intro_live_count;\n"
            "      MINITOR_LOG( CORE_TAG, \"Intro circuit %d/3 siap\", working_circuit->service->intro_live_count );\n"
            "\n"
            "      if ( working_circuit->service->intro_live_count == 3 && working_circuit->service->hsdir_sent == 0 )\n"
            "      {\n"
            "        MINITOR_LOG( CORE_TAG, \"Publikasi descriptor ke HSDir...\" );\n",
            "log intro circuit progress"
        ),
        (
            "        // TODO check actual response for success\n"
            "\n"
            "        working_circuit->service->hsdir_sent++;",
            "        {\n"
            "          char hs_resp[65];\n"
            "          int rlen = cell->payload.relay.length < 64 ? cell->payload.relay.length : 64;\n"
            "          memcpy( hs_resp, cell->payload.relay.data, rlen );\n"
            "          hs_resp[rlen] = 0;\n"
            "          char* cr = strpbrk( hs_resp, \"\\r\\n\" );\n"
            "          if ( cr ) *cr = 0;\n"
            "          if ( strstr( hs_resp, \" 200 \" ) == NULL && strstr( hs_resp, \" 200\" ) == NULL )\n"
            "          {\n"
            "            MINITOR_LOG( CORE_TAG, \"HSDir menolak descriptor (%s), mencoba ulang\", hs_resp );\n"
            "            goto circuit_rebuild;\n"
            "          }\n"
            "        }\n"
            "\n"
            "        working_circuit->service->hsdir_sent++;\n"
            "        g_tor_hsdir_sent++;\n"
            "        if ( working_circuit->service->hsdir_to_send > 0 ) g_tor_hsdir_total = working_circuit->service->hsdir_to_send;",
            "verify actual HTTP 200 OK from Tor HSDir"
        ),
        (
            "static void v_handle_conn_close( uint32_t conn_id )\n"
            "{\n"
            "  int i = 0;",
            "static void v_handle_conn_close( uint32_t conn_id )\n"
            "{\n"
            "  int i = 0;\n"
            "  g_tor_guard_live = 0;",
            "reset g_tor_guard_live on Guard disconnect"
        ),
        (
            "    if ( or_connection == NULL )\n"
            "    {\n"
            "      working_circuit = working_circuit->next;\n"
            "\n"
            "      continue;\n"
            "    }\n"
            "\n"
            "    padding_cell = malloc( MINITOR_CELL_LEN );",
            "    if ( or_connection == NULL )\n"
            "    {\n"
            "      working_circuit = working_circuit->next;\n"
            "\n"
            "      continue;\n"
            "    }\n"
            "    if ( or_connection->status != CONNECTION_LIVE )\n"
            "    {\n"
            "      MINITOR_MUTEX_GIVE( connection_access_mutex[or_connection->mutex_index] );\n"
            "      working_circuit = working_circuit->next;\n"
            "      continue;\n"
            "    }\n"
            "\n"
            "    padding_cell = malloc( MINITOR_CELL_LEN );",
            "skip sending PADDING on unauthenticated Guard mid-handshake"
        ),
        (
            "      or_connection->status = CONNECTION_LIVE;\n",
            "      or_connection->status = CONNECTION_LIVE;\n"
            "      g_tor_guard_live = 1;\n"
            "      MINITOR_LOG( CORE_TAG, \"Guard Tor terhubung (TLS OK)\" );\n"
            "      wolfSSL_FreeArrays( or_connection->ssl );\n",
            "reclaim wolfSSL handshake arrays and mark Guard LIVE"
        ),
        (
            "  core_internal_queue = MINITOR_QUEUE_CREATE( 25, sizeof( OnionMessage* ) );\n",
            "  if ( core_internal_queue == NULL ) core_internal_queue = MINITOR_QUEUE_CREATE( 25, sizeof( OnionMessage* ) );\n",
            "avoid recreating core_internal_queue"
        ),
        (
            "    MINITOR_LOG( CORE_TAG, \"Heap check %d, command: %d\", xPortGetFreeHeapSize(), onion_message->type );\n",
            "    /* v3: silenced per-message heap spam for clean serial output */\n",
            "silence Heap check spam in v_minitor_daemon"
        ),
        (
            "    MINITOR_LOG( CORE_TAG, \"message processed\" );\n",
            "    /* v3: silenced per-message completion spam */\n",
            "silence message processed spam in v_minitor_daemon"
        ),
        (
            "    case CIRCUIT_INTRO_LIVE:\n"
            "    case CIRCUIT_RENDEZVOUS:\n",
            "    case CIRCUIT_STANDBY:\n"
            "      goto circuit_rebuild;\n"
            "    case CIRCUIT_INTRO_LIVE:\n"
            "    case CIRCUIT_RENDEZVOUS:\n",
            "cleanly destroy closed standby circuits instead of leaving zombies"
        ),
        (
            "  if ( rend_circuit != NULL )\n"
            "  {\n"
            "    // MUTEX TAKE\n"
            "    or_connection = px_get_conn_by_id_and_lock( rend_circuit->conn_id );\n"
            "\n"
            "    v_onion_service_handle_local_tcp_data( rend_circuit, or_connection, tcp_traffic );\n"
            "\n"
            "    MINITOR_MUTEX_GIVE( connection_access_mutex[or_connection->mutex_index] );\n"
            "    // MUTEX GIVE\n"
            "  }\n"
            "  else if ( tcp_traffic->length > 0 )\n"
            "  {\n"
            "    free( tcp_traffic->data );\n"
            "  }",
            "  if ( rend_circuit != NULL )\n"
            "  {\n"
            "    or_connection = px_get_conn_by_id_and_lock( rend_circuit->conn_id );\n"
            "    if ( or_connection != NULL )\n"
            "    {\n"
            "      v_onion_service_handle_local_tcp_data( rend_circuit, or_connection, tcp_traffic );\n"
            "      MINITOR_MUTEX_GIVE( connection_access_mutex[or_connection->mutex_index] );\n"
            "    }\n"
            "    else if ( tcp_traffic->length > 0 )\n"
            "    {\n"
            "      free( tcp_traffic->data );\n"
            "    }\n"
            "  }\n"
            "  else if ( tcp_traffic->length > 0 )\n"
            "  {\n"
            "    free( tcp_traffic->data );\n"
            "  }\n"
            "  if ( tcp_traffic->length == 0 )\n"
            "  {\n"
            "    v_cleanup_local_connection( tcp_traffic->circ_id, tcp_traffic->stream_id );\n"
            "  }",
            "null-guard or_connection, prevent double-free of tcp_traffic->data, and close local socket on EOF"
        ),
    ])

    # 8a. Patch include/minitor_service.h: expose Direct Static HTTP registration API
    patch_file(comp / "include/minitor_service.h", [
        (
            "int d_setup_onion_service( unsigned short local_port, unsigned short exit_port, const char* onion_service_directory );",
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "int d_setup_onion_service( unsigned short local_port, unsigned short exit_port, const char* onion_service_directory );\n"
            "void v_minitor_set_static_html( const char* html, size_t html_len );\n"
            "void v_minitor_set_static_html_path( const char* spiffs_path );\n"
            "extern volatile uint32_t g_tor_visitor_hits;",
            "declare v_minitor_set_static_html in minitor_service.h"
        ),
    ])

    # 8. Patch src/onion_service.c: Direct Static HTTP (no loopback/httpd/LOCAL_HANDLER), vanity expanded key, key-size typo fix, EDLink parsing in INTRODUCE2, 0 standby circuits, safe error handling, ready flag
    mkdir_replacement = "if ( 0 )" if not args.posix else "if ( mkdir( onion_service_directory, 0755 ) < 0 && errno != EEXIST )"
    direct_http_impl = (
        "/* === Direct Static HTTP Responder (bypasses loopback TCP, esp_http_server, and LOCAL_HANDLER) === */\n"
        "#define DIRECT_HTTP_MAX_STREAMS 8\n"
        "typedef struct {\n"
        "  uint32_t circ_id;\n"
        "  uint16_t stream_id;\n"
        "  uint8_t active;\n"
        "  uint8_t responded;\n"
        "  uint8_t req_kind; /* 0=GET 200+body, 1=favicon 204, 2=HEAD 200 */\n"
        "  uint8_t seen_first;\n"
        "  uint8_t crlf_state;\n"
        "} DirectHttpStream;\n"
        "\n"
        "static const char* g_static_html = NULL;\n"
        "static size_t g_static_html_len = 0;\n"
        "static const char* g_static_html_path = NULL;\n"
        "volatile uint32_t g_tor_visitor_hits = 0;\n"
        "static DirectHttpStream g_direct_streams[DIRECT_HTTP_MAX_STREAMS];\n"
        "\n"
        "void v_minitor_set_static_html( const char* html, size_t html_len )\n"
        "{\n"
        "  g_static_html = html;\n"
        "  g_static_html_len = html_len;\n"
        "  memset( g_direct_streams, 0, sizeof( g_direct_streams ) );\n"
        "}\n"
        "\n"
        "void v_minitor_set_static_html_path( const char* spiffs_path )\n"
        "{\n"
        "  g_static_html_path = spiffs_path;\n"
        "}\n"
        "\n"
        "static DirectHttpStream* px_direct_stream_get( uint32_t circ_id, uint16_t stream_id, int create )\n"
        "{\n"
        "  int free_idx = -1;\n"
        "  for ( int i = 0; i < DIRECT_HTTP_MAX_STREAMS; i++ )\n"
        "  {\n"
        "    if ( g_direct_streams[i].active && g_direct_streams[i].circ_id == circ_id && g_direct_streams[i].stream_id == stream_id )\n"
        "      return &g_direct_streams[i];\n"
        "    if ( !g_direct_streams[i].active && free_idx < 0 ) free_idx = i;\n"
        "  }\n"
        "  if ( !create ) return NULL;\n"
        "  if ( free_idx < 0 ) free_idx = 0; /* evict oldest slot if saturated */\n"
        "  memset( &g_direct_streams[free_idx], 0, sizeof( DirectHttpStream ) );\n"
        "  g_direct_streams[free_idx].circ_id = circ_id;\n"
        "  g_direct_streams[free_idx].stream_id = stream_id;\n"
        "  g_direct_streams[free_idx].active = 1;\n"
        "  return &g_direct_streams[free_idx];\n"
        "}\n"
        "\n"
        "static void v_direct_stream_clear( uint32_t circ_id, uint16_t stream_id )\n"
        "{\n"
        "  DirectHttpStream* s = px_direct_stream_get( circ_id, stream_id, 0 );\n"
        "  if ( s ) s->active = 0;\n"
        "}\n"
        "\n"
        "static int d_direct_send_end( OnionCircuit* circuit, DlConnection* or_connection, uint16_t stream_id, uint8_t reason )\n"
        "{\n"
        "  Cell* end_cell = malloc( MINITOR_CELL_LEN );\n"
        "  if ( !end_cell ) return -1;\n"
        "  memset( end_cell, 0, MINITOR_CELL_LEN );\n"
        "  end_cell->circ_id = circuit->circ_id;\n"
        "  end_cell->command = RELAY;\n"
        "  end_cell->payload.relay.relay_command = RELAY_END;\n"
        "  end_cell->payload.relay.stream_id = stream_id;\n"
        "  end_cell->payload.relay.length = 1;\n"
        "  end_cell->payload.relay.destroy_code = reason;\n"
        "  end_cell->length = FIXED_CELL_HEADER_SIZE + RELAY_CELL_HEADER_SIZE + 1;\n"
        "  return d_send_relay_cell_and_free( or_connection, end_cell, &circuit->relay_list, circuit->hs_crypto );\n"
        "}\n"
        "\n"
        "/* shortcut: streams payload without waiting for stream SENDME, add SENDME pacing if index.html exceeds ~200 KB */\n"
        "static int d_direct_send_bytes( OnionCircuit* circuit, DlConnection* or_connection, uint16_t stream_id, const uint8_t* buf, size_t len )\n"
        "{\n"
        "  size_t off = 0;\n"
        "  while ( off < len )\n"
        "  {\n"
        "    size_t chunk = len - off;\n"
        "    if ( chunk > (size_t)(RELAY_PAYLOAD_LEN) ) chunk = (size_t)(RELAY_PAYLOAD_LEN);\n"
        "    Cell* cell = malloc( MINITOR_CELL_LEN );\n"
        "    if ( !cell ) return -1;\n"
        "    memset( cell, 0, MINITOR_CELL_LEN );\n"
        "    cell->circ_id = circuit->circ_id;\n"
        "    cell->command = RELAY;\n"
        "    cell->payload.relay.relay_command = RELAY_DATA;\n"
        "    cell->payload.relay.stream_id = stream_id;\n"
        "    cell->payload.relay.length = (uint16_t)chunk;\n"
        "    memcpy( cell->payload.relay.data, buf + off, chunk );\n"
        "    cell->length = FIXED_CELL_HEADER_SIZE + RELAY_CELL_HEADER_SIZE + (uint16_t)chunk;\n"
        "    if ( d_send_relay_cell_and_free( or_connection, cell, &circuit->relay_list, circuit->hs_crypto ) < 0 ) return -1;\n"
        "    off += chunk;\n"
        "  }\n"
        "  return 0;\n"
        "}\n"
        "\n"
        "static int d_direct_http_on_data( OnionCircuit* circuit, DlConnection* or_connection, Cell* relay_cell )\n"
        "{\n"
        "  uint16_t sid = relay_cell->payload.relay.stream_id;\n"
        "  uint16_t rlen = relay_cell->payload.relay.length;\n"
        "  if ( rlen > (uint16_t)(RELAY_PAYLOAD_LEN) ) rlen = (uint16_t)(RELAY_PAYLOAD_LEN);\n"
        "  DirectHttpStream* s = px_direct_stream_get( circuit->circ_id, sid, 1 );\n"
        "  if ( !s || s->responded ) return 0;\n"
        "  const uint8_t* p = relay_cell->payload.relay.data;\n"
        "  if ( !s->seen_first && rlen > 0 )\n"
        "  {\n"
        "    s->seen_first = 1;\n"
        "    if ( ( rlen >= 16 && memcmp( p, \"GET /favicon.ico\", 16 ) == 0 ) ||\n"
        "         ( rlen >= 17 && memcmp( p, \"HEAD /favicon.ico\", 17 ) == 0 ) )\n"
        "      s->req_kind = 1;\n"
        "    else if ( rlen >= 5 && memcmp( p, \"HEAD \", 5 ) == 0 )\n"
        "      s->req_kind = 2;\n"
        "    else\n"
        "      s->req_kind = 0;\n"
        "  }\n"
        "  int header_done = 0;\n"
        "  for ( uint16_t i = 0; i < rlen; i++ )\n"
        "  {\n"
        "    uint8_t c = p[i];\n"
        "    if ( c == '\\r' )\n"
        "      s->crlf_state = ( s->crlf_state == 2 ) ? 3 : 1;\n"
        "    else if ( c == '\\n' )\n"
        "    {\n"
        "      if ( s->crlf_state == 1 ) s->crlf_state = 2;\n"
        "      else if ( s->crlf_state == 2 || s->crlf_state == 3 ) { header_done = 1; break; }\n"
        "      else s->crlf_state = 2;\n"
        "    }\n"
        "    else\n"
        "      s->crlf_state = 0;\n"
        "  }\n"
        "  if ( !header_done ) return 0;\n"
        "  s->responded = 1;\n"
        "  FILE* custom_fp = NULL;\n"
        "  size_t body_len = g_static_html_len;\n"
        "  if ( g_static_html_path != NULL )\n"
        "  {\n"
        "    custom_fp = fopen( g_static_html_path, \"rb\" );\n"
        "    if ( custom_fp != NULL )\n"
        "    {\n"
        "      if ( fseek( custom_fp, 0, SEEK_END ) == 0 )\n"
        "      {\n"
        "        long sz = ftell( custom_fp );\n"
        "        if ( sz > 0 && fseek( custom_fp, 0, SEEK_SET ) == 0 )\n"
        "          body_len = (size_t)sz;\n"
        "        else { fclose( custom_fp ); custom_fp = NULL; }\n"
        "      }\n"
        "      else { fclose( custom_fp ); custom_fp = NULL; }\n"
        "    }\n"
        "  }\n"
        "  char hdr[192];\n"
        "  int hlen;\n"
        "  if ( s->req_kind == 1 )\n"
        "  {\n"
        "    hlen = snprintf( hdr, sizeof( hdr ), \"HTTP/1.1 204 No Content\\r\\nConnection: close\\r\\n\\r\\n\" );\n"
        "  }\n"
        "  else\n"
        "  {\n"
        "    hlen = snprintf( hdr, sizeof( hdr ),\n"
        "      \"HTTP/1.1 200 OK\\r\\nContent-Type: text/html; charset=utf-8\\r\\nContent-Length: %u\\r\\nConnection: close\\r\\n\\r\\n\",\n"
        "      (unsigned)body_len );\n"
        "  }\n"
        "  if ( hlen < 0 || (size_t)hlen >= sizeof( hdr ) ) { if ( custom_fp ) fclose( custom_fp ); return -1; }\n"
        "  if ( d_direct_send_bytes( circuit, or_connection, sid, (const uint8_t*)hdr, (size_t)hlen ) < 0 ) { if ( custom_fp ) fclose( custom_fp ); return -1; }\n"
        "  if ( s->req_kind == 0 && body_len > 0 )\n"
        "  {\n"
        "    if ( custom_fp != NULL )\n"
        "    {\n"
        "      uint8_t fbuf[RELAY_PAYLOAD_LEN];\n"
        "      size_t rem = body_len;\n"
        "      while ( rem > 0 )\n"
        "      {\n"
        "        size_t want = rem < sizeof( fbuf ) ? rem : sizeof( fbuf );\n"
        "        size_t got = fread( fbuf, 1, want, custom_fp );\n"
        "        if ( got == 0 ) break;\n"
        "        if ( d_direct_send_bytes( circuit, or_connection, sid, fbuf, got ) < 0 ) { fclose( custom_fp ); return -1; }\n"
        "        rem -= got;\n"
        "      }\n"
        "    }\n"
        "    else if ( g_static_html_len > 0 )\n"
        "    {\n"
        "      if ( d_direct_send_bytes( circuit, or_connection, sid, (const uint8_t*)g_static_html, g_static_html_len ) < 0 ) return -1;\n"
        "    }\n"
        "    g_tor_visitor_hits++;\n"
        "  }\n"
        "  if ( custom_fp ) fclose( custom_fp );\n"
        "  d_direct_send_end( circuit, or_connection, sid, REASON_DONE );\n"
        "  s->active = 0;\n"
        "  MINITOR_LOG( MINITOR_TAG, \"HTTP terkirim (body=%u B, hits=%u)\",\n"
        "    (unsigned)( s->req_kind == 0 ? body_len : 0 ), (unsigned)g_tor_visitor_hits );\n"
        "  return 0;\n"
        "}\n"
        "\n"
        "void v_onion_service_handle_local_tcp_data( OnionCircuit* circuit, DlConnection* or_connection, ServiceTcpTraffic* tcp_traffic )"
    )
    patch_file(comp / "src/onion_service.c", [
        (
            "#include \"../h/models/revision_counter.h\"\n",
            "#include \"../h/models/revision_counter.h\"\n"
            "extern volatile int g_tor_hsdir_sent;\n"
            "extern volatile int g_tor_hsdir_total;\n"
            "extern volatile int g_tor_hsdir_failed;\n",
            "import real HTTP-200 HSDir counters in onion_service.c"
        ),
        (
            "void v_onion_service_handle_local_tcp_data( OnionCircuit* circuit, DlConnection* or_connection, ServiceTcpTraffic* tcp_traffic )",
            direct_http_impl,
            "add Direct Static HTTP responder in onion_service.c"
        ),
        (
            "    case RELAY_DATA:\n"
            "      if\n"
            "      (\n"
            "        d_forward_to_local_connection(\n"
            "          relay_cell->circ_id,\n"
            "          relay_cell->payload.relay.stream_id,\n"
            "          relay_cell->payload.relay.data,\n"
            "          relay_cell->payload.relay.length\n"
            "        ) < 0\n"
            "      )\n"
            "      {\n"
            "        MINITOR_LOG( MINITOR_TAG, \"Failed to handle RELAY_DATA cell\" );\n"
            "\n"
            "        goto circuit_rebuild;\n"
            "      }\n"
            "\n"
            "      break;",
            "    case RELAY_DATA:\n"
            "      if ( g_static_html != NULL )\n"
            "      {\n"
            "        if ( d_direct_http_on_data( circuit, or_connection, relay_cell ) < 0 )\n"
            "        {\n"
            "          MINITOR_LOG( MINITOR_TAG, \"Direct HTTP response send failed\" );\n"
            "          goto circuit_rebuild;\n"
            "        }\n"
            "      }\n"
            "      else if\n"
            "      (\n"
            "        d_forward_to_local_connection(\n"
            "          relay_cell->circ_id,\n"
            "          relay_cell->payload.relay.stream_id,\n"
            "          relay_cell->payload.relay.data,\n"
            "          relay_cell->payload.relay.length\n"
            "        ) < 0\n"
            "      )\n"
            "      {\n"
            "        MINITOR_LOG( MINITOR_TAG, \"Failed to handle RELAY_DATA cell\" );\n"
            "        goto circuit_rebuild;\n"
            "      }\n"
            "      break;",
            "route RELAY_DATA directly to static HTTP responder when registered"
        ),
        (
            "    case RELAY_END:\n"
            "      MINITOR_MUTEX_GIVE( access_mutex );\n"
            "      // MUTEX GIVE\n"
            "\n"
            "      access_mutex = NULL;\n"
            "\n"
            "      v_cleanup_local_connection( relay_cell->circ_id, relay_cell->payload.relay.stream_id );\n"
            "\n"
            "      break;",
            "    case RELAY_END:\n"
            "      if ( g_static_html != NULL )\n"
            "      {\n"
            "        v_direct_stream_clear( relay_cell->circ_id, relay_cell->payload.relay.stream_id );\n"
            "      }\n"
            "      else\n"
            "      {\n"
            "        MINITOR_MUTEX_GIVE( access_mutex );\n"
            "        access_mutex = NULL;\n"
            "        v_cleanup_local_connection( relay_cell->circ_id, relay_cell->payload.relay.stream_id );\n"
            "      }\n"
            "      break;",
            "clean direct HTTP stream slot on RELAY_END without touching local connections"
        ),
        (
            "      if ( d_onion_service_handle_relay_begin( circuit, or_connection, relay_cell ) < 0 )\n"
            "      {\n"
            "        MINITOR_LOG( MINITOR_TAG, \"Failed to handle RELAY_BEGIN cell\" );\n"
            "\n"
            "        goto circuit_rebuild;\n"
            "      }",
            "      if ( d_onion_service_handle_relay_begin( circuit, or_connection, relay_cell ) < 0 )\n"
            "      {\n"
            "        MINITOR_LOG( MINITOR_TAG, \"Failed to handle RELAY_BEGIN cell\" );\n"
            "        or_connection = px_get_conn_by_id_and_lock( circuit->conn_id );\n"
            "        if ( or_connection != NULL ) goto circuit_rebuild;\n"
            "      }",
            "re-acquire Guard lock before circuit_rebuild on RELAY_BEGIN error"
        ),
        (
            "      if ( d_onion_service_handle_introduce_2( circuit, relay_cell ) < 0 )\n"
            "      {\n"
            "        MINITOR_LOG( MINITOR_TAG, \"Failed to handle RELAY_COMMAND_INTRODUCE2 cell\" );\n"
            "\n"
            "        goto circuit_rebuild;\n"
            "      }",
            "      if ( d_onion_service_handle_introduce_2( circuit, relay_cell ) < 0 )\n"
            "      {\n"
            "        MINITOR_LOG( MINITOR_TAG, \"Ignoring failed RELAY_COMMAND_INTRODUCE2 cell (keeping Intro Circuit alive)\" );\n"
            "      }",
            "keep live Intro Circuit intact when a single INTRODUCE2 cell fails"
        ),
        (
            "  addr = malloc( strlen( (char*)begin_cell->payload.relay.data ) + 1 );\n"
            "\n"
            "  strcpy( addr, (char*)begin_cell->payload.relay.data );\n"
            "\n"
            "  for ( i = 0; i < strlen( addr ); i++ )\n"
            "  {\n"
            "    if ( addr[i] == ':' )\n"
            "    {\n"
            "      // increment past the ':' before port parse starts\n"
            "      for ( i = i + 1; i < strlen( addr ); i++ )\n"
            "      {\n"
            "        port *= 10;\n"
            "        port += addr[i] - '0';\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "\n"
            "  if ( port == 0 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"failed to find RELAY_BEGIN port\" );\n"
            "\n"
            "    ret = -1;\n"
            "    goto finish;\n"
            "  }\n"
            "\n"
            "  if ( port != rend_circuit->service->exit_port && port != 443 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"request was for the wrong port: %d, looking for: %d\", port, rend_circuit->service->exit_port );\n"
            "\n"
            "    ret = -1;\n"
            "    goto finish;\n"
            "  }\n"
            "\n"
            "  if ( d_create_local_connection( begin_cell->circ_id, begin_cell->payload.relay.stream_id, rend_circuit->service->local_port ) < 0 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"couldn't create local connection\" );\n"
            "\n"
            "    ret = -1;\n"
            "    goto finish;\n"
            "  }\n",
            "  {\n"
            "    uint16_t blen = begin_cell->payload.relay.length;\n"
            "    if ( blen > (uint16_t)(RELAY_PAYLOAD_LEN) ) blen = (uint16_t)(RELAY_PAYLOAD_LEN);\n"
            "    addr = malloc( (size_t)blen + 1 );\n"
            "    if ( !addr ) { ret = -1; goto finish; }\n"
            "    memcpy( addr, begin_cell->payload.relay.data, blen );\n"
            "    addr[blen] = '\\0';\n"
            "  }\n"
            "  for ( i = 0; addr[i] != '\\0'; i++ )\n"
            "  {\n"
            "    if ( addr[i] == ':' )\n"
            "    {\n"
            "      for ( i = i + 1; addr[i] >= '0' && addr[i] <= '9'; i++ )\n"
            "      {\n"
            "        port = (uint16_t)( port * 10 + ( addr[i] - '0' ) );\n"
            "      }\n"
            "      break;\n"
            "    }\n"
            "  }\n"
            "  if ( port == 0 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"failed to find RELAY_BEGIN port\" );\n"
            "    ret = -1;\n"
            "    goto finish;\n"
            "  }\n"
            "  if ( g_static_html != NULL )\n"
            "  {\n"
            "    if ( port != rend_circuit->service->exit_port )\n"
            "    {\n"
            "      MINITOR_LOG( MINITOR_TAG, \"[TOR] Menolak port %d dengan RELAY_END (bukan port %d)\", port, rend_circuit->service->exit_port );\n"
            "      or_connection = px_get_conn_by_id_and_lock( rend_circuit->conn_id );\n"
            "      if ( or_connection != NULL )\n"
            "      {\n"
            "        d_direct_send_end( rend_circuit, or_connection, begin_cell->payload.relay.stream_id, REASON_CONNECTREFUSED );\n"
            "        MINITOR_MUTEX_GIVE( connection_access_mutex[or_connection->mutex_index] );\n"
            "      }\n"
            "      ret = 0;\n"
            "      goto finish;\n"
            "    }\n"
            "    MINITOR_LOG( MINITOR_TAG, \"[TOR] Pengunjung terhubung (DIRECT HTTP stream=%u port=%d)\", (unsigned)begin_cell->payload.relay.stream_id, port );\n"
            "    px_direct_stream_get( begin_cell->circ_id, begin_cell->payload.relay.stream_id, 1 );\n"
            "  }\n"
            "  else\n"
            "  {\n"
            "    if ( port != rend_circuit->service->exit_port && port != 443 )\n"
            "    {\n"
            "      MINITOR_LOG( MINITOR_TAG, \"request was for the wrong port: %d, looking for: %d\", port, rend_circuit->service->exit_port );\n"
            "      ret = -1;\n"
            "      goto finish;\n"
            "    }\n"
            "    MINITOR_LOG( MINITOR_TAG, \"[TOR] Pengunjung terhubung (RELAY_BEGIN port=%d -> local %d)\", port, rend_circuit->service->local_port );\n"
            "    if ( d_create_local_connection( begin_cell->circ_id, begin_cell->payload.relay.stream_id, rend_circuit->service->local_port ) < 0 )\n"
            "    {\n"
            "      MINITOR_LOG( MINITOR_TAG, \"couldn't create local connection\" );\n"
            "      ret = -1;\n"
            "      goto finish;\n"
            "    }\n"
            "  }\n",
            "handle RELAY_BEGIN directly for static HTML (and refuse wrong ports like 443 cleanly)"
        ),
        (
            "  or_connection = px_get_conn_by_id_and_lock( or_connection->conn_id );\n",
            "  or_connection = px_get_conn_by_id_and_lock( rend_circuit->conn_id );\n",
            "use rend_circuit->conn_id instead of unlocked or_connection->conn_id"
        ),
        (
            "  if ( now - intro_circuit->service->rend_timestamp < 5 )\n"
            "  {\n"
            "#ifdef DEBUG_MINITOR\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Rate limit in effect, dropping intro\" );\n"
            "#endif\n"
            "\n"
            "    return -1;\n"
            "  }",
            "  if ( now - intro_circuit->service->rend_timestamp < 1 )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Rate limit in effect (<1s), silently dropping duplicate intro\" );\n"
            "    return 0;\n"
            "  }",
            "use 1s non-destructive rate limit so parallel browser requests do not drop Intro circuits"
        ),
        (
            "  rend_relay = malloc( sizeof( OnionRelay ) );\n"
            "  rend_relay->address = 0;\n"
            "  rend_relay->or_port = 0;",
            "  rend_relay = malloc( sizeof( OnionRelay ) );\n"
            "  memset( rend_relay, 0, sizeof( OnionRelay ) );",
            "zero-initialize rend_relay so master_key has no garbage when EDLink is absent"
        ),
        (
            "    else if ( ((LinkSpecifier*)introduce_p)->type == LEGACYLink )\n"
            "    {\n"
            "      memcpy( rend_relay->identity, ((LinkSpecifier*)introduce_p)->specifier, ID_LENGTH );\n"
            "    }\n",
            "    else if ( ((LinkSpecifier*)introduce_p)->type == LEGACYLink )\n"
            "    {\n"
            "      memcpy( rend_relay->identity, ((LinkSpecifier*)introduce_p)->specifier, ID_LENGTH );\n"
            "    }\n"
            "    else if ( ((LinkSpecifier*)introduce_p)->type == EDLink && ((LinkSpecifier*)introduce_p)->length == H_LENGTH )\n"
            "    {\n"
            "      memcpy( rend_relay->master_key, ((LinkSpecifier*)introduce_p)->specifier, H_LENGTH );\n"
            "    }\n",
            "parse EDLink in INTRODUCE2 rendezvous specifiers"
        ),
        (
            "  int epoch_hours = valid_after / 3600 + 3;\n",
            "  time_t cert_now = time( NULL );\n"
            "  int epoch_hours = (int)( ( cert_now > valid_after ? cert_now : valid_after ) / 3600 ) + 6;\n",
            "base crosscert expiration on current time (+6h) instead of stale cached valid_after"
        ),
        (
            "  wolf_succ = wc_Sha512Hash( out_priv_key, ED25519_KEY_SIZE, tmp_priv_key );\n",
            "  if ( master_key->expanded == 1 ) { memcpy( tmp_priv_key, master_key->k, ED25519_PRV_KEY_SIZE ); wolf_succ = 0; }\n"
            "  else { wolf_succ = wc_Sha512Hash( out_priv_key, ED25519_KEY_SIZE, tmp_priv_key ); }\n",
            "support expanded master key in d_derive_blinded_key"
        ),
        (
            "  blinded_key->pubKeySet = 1;\n",
            "  blinded_key->pubKeySet = 1; blinded_key->expanded = 1; blinded_key->no_clamp = 1;\n",
            "mark blinded key expanded/no_clamp"
        ),
        (
            "  if ( stat( onion_service_directory, &st ) == -1 )\n"
            "  {\n"
            "    if ( mkdir( onion_service_directory, 0755 ) < 0 )",
            "  snprintf( working_file, sizeof( working_file ), \"%s/private_key_ed25519\", onion_service_directory );\n"
            "  if ( stat( working_file, &st ) == -1 )\n"
            "  {\n"
            f"    {mkdir_replacement}",
            "check private_key_ed25519 file existence instead of directory"
        ),
        (
            "    if ( read( fd, tmp_priv_key, sizeof( char ) * ED25519_PUB_KEY_SIZE ) < 0 )",
            "    if ( read( fd, tmp_priv_key, sizeof( char ) * ED25519_PRV_KEY_SIZE ) < 0 )",
            "fix upstream priv key read size typo"
        ),
        (
            "    if ( read( fd, tmp_pub_key, sizeof( char ) * ED25519_PRV_KEY_SIZE ) < 0 )",
            "    if ( read( fd, tmp_pub_key, sizeof( char ) * ED25519_PUB_KEY_SIZE ) < 0 )",
            "fix upstream pub key read size typo"
        ),
        (
            "    wolf_succ = wc_ed25519_import_private_key( tmp_priv_key, ED25519_PRV_KEY_SIZE, tmp_pub_key, ED25519_PUB_KEY_SIZE, &onion_service->master_key );",
            "    memcpy( onion_service->master_key.k, tmp_priv_key, ED25519_PRV_KEY_SIZE );\n"
            "    memcpy( onion_service->master_key.p, tmp_pub_key, ED25519_PUB_KEY_SIZE );\n"
            "    onion_service->master_key.privKeySet = 1; onion_service->master_key.pubKeySet = 1;\n"
            "    onion_service->master_key.no_clamp = 1; onion_service->master_key.expanded = 1; wolf_succ = 0;",
            "import expanded 64-byte vanity private key directly"
        ),
        (
            "  service->hsdir_to_send = service->target_relays[0]->length + service->target_relays[1]->length;\n"
            "  service->hsdir_sent = 0;\n",
            "  service->hsdir_to_send = service->target_relays[0]->length + service->target_relays[1]->length;\n"
            "  service->hsdir_sent = 0;\n"
            "  g_tor_hsdir_sent = 0;\n"
            "  g_tor_hsdir_failed = 0;\n"
            "  g_tor_hsdir_total = service->hsdir_to_send;\n",
            "reset real HTTP-200 HSDir counters at start of descriptor push"
        ),
        (
            '    MINITOR_LOG( MINITOR_TAG, "onion servie hostname: %s", onion_service->hostname );\n',
            "    /* silenced (printed by ESPTOR main) */\n",
            "silence duplicate onion servie hostname log"
        ),
        (
            "  if ( service->hsdir_sent == service->hsdir_to_send )\n"
            "  {\n"
            "    MINITOR_LOG( MINITOR_TAG, \"Hidden service ready at: %s\", service->hostname );\n",
            "  MINITOR_LOG( MINITOR_TAG, \"Progres HSDir: %d/%d OK\", g_tor_hsdir_sent, service->hsdir_to_send );\n"
            "  if ( service->hsdir_sent == service->hsdir_to_send )\n"
            "  {\n"
            "    if ( g_tor_hsdir_sent > 0 )\n"
            "    {\n"
            "      { FILE* fready = fopen( FILESYSTEM_PREFIX \"my_onion/ready\", \"w\" ); if ( fready ) { fputs( \"ready\", fready ); fclose( fready ); } }\n"
            "    }\n"
            "    else\n"
            "    {\n"
            "      MINITOR_LOG( MINITOR_TAG, \"GAGAL: 0/%d HSDir menerima descriptor\", service->hsdir_to_send );\n"
            "      g_tor_hsdir_failed = 1;\n"
            "    }\n",
            "only mark hidden service ready when at least one HSDir returned HTTP 200 OK"
        ),
        (
            "    for ( ; i < 2; i++ )\n"
            "    {\n"
            "      // create a standby circuit",
            "    for ( ; i < 0; i++ )\n"
            "    {\n"
            "      // disable idle standby circuits (fresh rend over live Guard takes ~1.5s and avoids 60s zombie circuits)",
            "disable stale standby circuits"
        ),
    ])

    # 8b. Patch src/models/revision_counter.c: monotonic timestamp revision-counter survives Erase Flash / board migration
    patch_file(comp / "src/models/revision_counter.c", [
        (
            "#include <unistd.h>\n",
            "#include <unistd.h>\n"
            "#include <time.h>\n",
            "include time.h for monotonic timestamp revision counter"
        ),
        (
            "  count++;\n"
            "\n"
            "  if ( count == INT_MAX )\n"
            "  {\n"
            "    count = 0;\n"
            "  }\n",
            "  count++;\n"
            "\n"
            "  {\n"
            "    /* Use epoch offset so revision-counter stays strictly higher even after Erase Flash */\n"
            "    time_t now = time( NULL );\n"
            "    if ( now > 1700000000 )\n"
            "    {\n"
            "      int ts_rev = (int)( now - 1700000000 );\n"
            "      if ( ts_rev > count ) count = ts_rev;\n"
            "    }\n"
            "  }\n"
            "\n"
            "  if ( count >= INT_MAX || count < 0 )\n"
            "  {\n"
            "    count = 1;\n"
            "  }\n",
            "keep revision-counter strictly monotonic across flash erases using NTP timestamp"
        ),
    ])

    # 9. Patch src/port.c (ESP32 FreeRTOS stack sizes + FIX UPSTREAM NULL PARAM BUG IN LOCAL_HANDLER!)
    if not args.posix:
        patch_file(comp / "src/port.c", [
            ('"MINITOR_DAEMON",\n    7168,', '"MINITOR_DAEMON",\n    14336,', "MINITOR_DAEMON stack 14KB"),
            ('"CONNECTIONS_DAEMON",\n    3072,', '"CONNECTIONS_DAEMON",\n    8192,', "CONNECTIONS_DAEMON stack 8KB"),
            ('"POLL_DAEMON",\n    2048,', '"POLL_DAEMON",\n    4096,', "POLL_DAEMON stack 4KB"),
            ('"LOCAL_HANDLER",\n    2048,\n    NULL,', '"LOCAL_HANDLER",\n    4096,\n    local_connection,', "LOCAL_HANDLER stack 4KB + pass local_connection instead of NULL (fixes EXCVADDR 0x28 panic)"),
        ])

    print(f"ESPTOR v3 patch OK (fs_prefix={fs_prefix}, posix={args.posix})")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"PATCH FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
