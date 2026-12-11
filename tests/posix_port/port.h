#ifndef MINITOR_PORT
#define MINITOR_PORT

#include "user_settings.h"
#include "../include/config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include "./port_types.h"

bool b_create_core_task(MinitorTask* handle);
bool b_create_connections_task(MinitorTask* handle);
bool b_create_poll_task(MinitorTask* handle);
bool b_create_local_connection_handler(MinitorTask* handle, void* local_connection);
bool b_create_fetch_task(MinitorTask* handle, void* consensus);
bool b_create_insert_task(MinitorTask* handle, void* consensus);

MinitorMutex posix_mutex_create(void);
bool posix_mutex_take_ms(MinitorMutex m, long ms);
bool posix_mutex_take_blocking(MinitorMutex m);
void posix_mutex_give(MinitorMutex m);

MinitorTimer posix_timer_create_ms(const char* name, long long ms, int repeat, void* data, void (*fn)(MinitorTimer));
void posix_timer_set_ms(MinitorTimer t, long long ms);
void posix_timer_reset(MinitorTimer t);
void posix_timer_stop(MinitorTimer t);

MinitorQueue posix_queue_create(int capacity, size_t item_size);
bool posix_queue_send(MinitorQueue q, const void* ptr, long ms);
bool posix_queue_recv(MinitorQueue q, void* ptr, long ms);
int posix_queue_waiting(MinitorQueue q);
void posix_queue_delete(MinitorQueue q);

uint32_t posix_random(void);
void posix_fill_random(void* dest, size_t len);
uint64_t posix_get_time_us(void);

#define MINITOR_MUTEX_CREATE() posix_mutex_create()
#define MINITOR_MUTEX_TAKE_MS(m, ms) posix_mutex_take_ms(m, ms)
#define MINITOR_MUTEX_TAKE_BLOCKING(m) posix_mutex_take_blocking(m)
#define MINITOR_MUTEX_GIVE(m) posix_mutex_give(m)

#define MINITOR_TIMER_CREATE_MS(name, ms, repeat, timer_p, fn) posix_timer_create_ms(name, (long long)(ms), repeat, timer_p, fn)
#define MINITOR_TIMER_SET_MS_BLOCKING(t, ms) posix_timer_set_ms(t, (long long)(ms))
#define MINITOR_TIMER_RESET_BLOCKING(t) posix_timer_reset(t)
#define MINITOR_TIMER_STOP_BLOCKING(t) posix_timer_stop(t)
#define MINITOR_TIMER_GET_DATA(t) ((t)->data)

#define MINITOR_QUEUE_CREATE(len, sz) posix_queue_create(len, sz)
#define MINITOR_ENQUEUE_MS(q, p, ms) posix_queue_send(q, p, ms)
#define MINITOR_ENQUEUE_BLOCKING(q, p) posix_queue_send(q, p, -1)
#define MINITOR_DEQUEUE_MS(q, p, ms) posix_queue_recv(q, p, ms)
#define MINITOR_DEQUEUE_BLOCKING(q, p) posix_queue_recv(q, p, -1)
#define MINITOR_DEQUEUE_NONBLOCKING(q, p) posix_queue_recv(q, p, 0)
#define MINITOR_QUEUE_MESSAGES_WAITING(q) posix_queue_waiting(q)
#define MINITOR_QUEUE_DELETE(q) posix_queue_delete(q)

static inline void posix_task_delete(void* task) {
  if (task == NULL) pthread_exit(NULL);
  else pthread_cancel((pthread_t)(uintptr_t)task);
}
#define MINITOR_TASK_DELETE(task) posix_task_delete((void*)(uintptr_t)(task))

#define MINITOR_RANDOM() posix_random()
#define MINITOR_FILL_RANDOM(dest, len) posix_fill_random(dest, len)
#define MINITOR_GET_TIME() posix_get_time_us()
#define MINITOR_GET_READABLE(sockfd, readable) ioctl(sockfd, FIONREAD, readable)
#define MINITOR_POLL(pollfds, len) poll(pollfds, len, 100)
#define MINITOR_RESTART_POLL() do {} while(0)

#define MINITOR_FE_SUB(a, b, c) lm_sub(a, b, c);
#define MINITOR_FE_ADD(a, b, c) lm_add(a, b, c);
#define MINITOR_FE_INVERT(a, b) lm_invert(a, b);
#define MINITOR_FE_MUL(a, b, c) lm_mul(a, b, c);
#define MINITOR_TIMEGM(tm) timegm(tm)

#define xPortGetFreeHeapSize() 180000
#define pdMS_TO_TICKS(ms) (ms)
#define vTaskDelay(ms) usleep((useconds_t)(ms) * 1000)

#define MINITOR_LOG(tag, fmt, ...) do { fprintf(stderr, "[%s] " fmt "\n", tag, ##__VA_ARGS__); fflush(stderr); } while(0)

#endif
