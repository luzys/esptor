#define _GNU_SOURCE
#include "../h/port.h"
#include "../h/core.h"
#include "../h/connections.h"
#include "../h/consensus.h"

#include <fcntl.h>

typedef struct {
  void (*fn)(void*);
  void* arg;
} ThreadWrap;

static void* thread_entry(void* arg)
{
  ThreadWrap w = *(ThreadWrap*)arg;
  free(arg);
  w.fn(w.arg);
  return NULL;
}

static bool spawn_thread(MinitorTask* handle, void (*fn)(void*), void* arg)
{
  ThreadWrap* w = (ThreadWrap*)malloc(sizeof(ThreadWrap));
  pthread_t tid;
  if (!w) return false;
  w->fn = fn;
  w->arg = arg;
  if (pthread_create(&tid, NULL, thread_entry, w) != 0) {
    free(w);
    return false;
  }
  pthread_detach(tid);
  if (handle) *handle = tid;
  return true;
}

bool b_create_core_task(MinitorTask* h) { return spawn_thread(h, v_minitor_daemon, NULL); }
bool b_create_connections_task(MinitorTask* h) { return spawn_thread(h, v_connections_daemon, NULL); }
bool b_create_poll_task(MinitorTask* h) { return spawn_thread(h, v_poll_daemon, NULL); }
bool b_create_local_connection_handler(MinitorTask* h, void* a) { (void)h; (void)a; return true; }
bool b_create_fetch_task(MinitorTask* h, void* c) { return spawn_thread(h, v_handle_relay_fetch, c); }
bool b_create_insert_task(MinitorTask* h, void* c) { return spawn_thread(h, v_handle_crypto_and_insert, c); }

MinitorMutex posix_mutex_create(void)
{
  pthread_mutex_t* m = (pthread_mutex_t*)malloc(sizeof(pthread_mutex_t));
  pthread_mutex_init(m, NULL);
  return m;
}

bool posix_mutex_take_blocking(MinitorMutex m)
{
  return pthread_mutex_lock(m) == 0;
}

bool posix_mutex_take_ms(MinitorMutex m, long ms)
{
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_sec += ms / 1000;
  ts.tv_nsec += (ms % 1000) * 1000000L;
  if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
  return pthread_mutex_timedlock(m, &ts) == 0;
}

void posix_mutex_give(MinitorMutex m)
{
  pthread_mutex_unlock(m);
}

static void* timer_thread(void* arg)
{
  port_timer_t* t = (port_timer_t*)arg;
  pthread_mutex_lock(&t->lock);
  while (!t->stop_flag) {
    if (!t->running) {
      pthread_cond_wait(&t->cond, &t->lock);
      continue;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += t->ms / 1000;
    ts.tv_nsec += (t->ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    int rc = pthread_cond_timedwait(&t->cond, &t->lock, &ts);
    if (rc == ETIMEDOUT && t->running && !t->stop_flag) {
      if (!t->repeat) t->running = 0;
      void (*fn)(MinitorTimer) = t->function;
      pthread_mutex_unlock(&t->lock);
      if (fn) fn(t);
      pthread_mutex_lock(&t->lock);
    }
  }
  pthread_mutex_unlock(&t->lock);
  return NULL;
}

MinitorTimer posix_timer_create_ms(const char* name, long long ms, int repeat, void* data, void (*fn)(MinitorTimer))
{
  (void)name;
  port_timer_t* t = (port_timer_t*)calloc(1, sizeof(port_timer_t));
  pthread_mutex_init(&t->lock, NULL);
  pthread_cond_init(&t->cond, NULL);
  t->ms = ms > 0 ? ms : 1000;
  t->repeat = repeat;
  t->data = data;
  t->function = fn;
  t->running = 0;
  pthread_create(&t->thread, NULL, timer_thread, t);
  pthread_detach(t->thread);
  return t;
}

void posix_timer_set_ms(MinitorTimer t, long long ms)
{
  if (!t) return;
  pthread_mutex_lock(&t->lock);
  t->ms = ms > 0 ? ms : 1000;
  t->running = 1;
  pthread_cond_signal(&t->cond);
  pthread_mutex_unlock(&t->lock);
}

void posix_timer_reset(MinitorTimer t)
{
  if (!t) return;
  pthread_mutex_lock(&t->lock);
  t->running = 1;
  pthread_cond_signal(&t->cond);
  pthread_mutex_unlock(&t->lock);
}

void posix_timer_stop(MinitorTimer t)
{
  if (!t) return;
  pthread_mutex_lock(&t->lock);
  t->running = 0;
  pthread_cond_signal(&t->cond);
  pthread_mutex_unlock(&t->lock);
}

MinitorQueue posix_queue_create(int capacity, size_t item_size)
{
  (void)item_size;
  port_queue_t* q = (port_queue_t*)calloc(1, sizeof(port_queue_t));
  q->capacity = capacity > 0 ? capacity : 16;
  q->buffer = (void**)calloc((size_t)q->capacity, sizeof(void*));
  pthread_mutex_init(&q->mutex, NULL);
  pthread_cond_init(&q->cond_full, NULL);
  pthread_cond_init(&q->cond_empty, NULL);
  return q;
}

bool posix_queue_send(MinitorQueue q, const void* ptr, long ms)
{
  void* val = *(void* const*)ptr;
  pthread_mutex_lock(&q->mutex);
  while (q->size == q->capacity) {
    if (ms == 0) { pthread_mutex_unlock(&q->mutex); return false; }
    if (ms < 0) {
      pthread_cond_wait(&q->cond_full, &q->mutex);
    } else {
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      ts.tv_sec += ms / 1000;
      ts.tv_nsec += (ms % 1000) * 1000000L;
      if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
      if (pthread_cond_timedwait(&q->cond_full, &q->mutex, &ts) == ETIMEDOUT) {
        pthread_mutex_unlock(&q->mutex);
        return false;
      }
    }
  }
  q->buffer[q->in] = val;
  q->in = (q->in + 1) % q->capacity;
  q->size++;
  pthread_cond_signal(&q->cond_empty);
  pthread_mutex_unlock(&q->mutex);
  return true;
}

bool posix_queue_recv(MinitorQueue q, void* ptr, long ms)
{
  pthread_mutex_lock(&q->mutex);
  while (q->size == 0) {
    if (ms == 0) { pthread_mutex_unlock(&q->mutex); return false; }
    if (ms < 0) {
      pthread_cond_wait(&q->cond_empty, &q->mutex);
    } else {
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      ts.tv_sec += ms / 1000;
      ts.tv_nsec += (ms % 1000) * 1000000L;
      if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
      if (pthread_cond_timedwait(&q->cond_empty, &q->mutex, &ts) == ETIMEDOUT) {
        pthread_mutex_unlock(&q->mutex);
        return false;
      }
    }
  }
  *(void**)ptr = q->buffer[q->out];
  q->out = (q->out + 1) % q->capacity;
  q->size--;
  pthread_cond_signal(&q->cond_full);
  pthread_mutex_unlock(&q->mutex);
  return true;
}

int posix_queue_waiting(MinitorQueue q)
{
  int n;
  pthread_mutex_lock(&q->mutex);
  n = q->size;
  pthread_mutex_unlock(&q->mutex);
  return n;
}

void posix_queue_delete(MinitorQueue q)
{
  if (!q) return;
  free(q->buffer);
  pthread_mutex_destroy(&q->mutex);
  pthread_cond_destroy(&q->cond_full);
  pthread_cond_destroy(&q->cond_empty);
  free(q);
}

void posix_fill_random(void* dest, size_t len)
{
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd >= 0) {
    size_t got = 0;
    while (got < len) {
      ssize_t n = read(fd, (uint8_t*)dest + got, len - got);
      if (n <= 0) break;
      got += (size_t)n;
    }
    close(fd);
  }
}

uint32_t posix_random(void)
{
  uint32_t v = 0;
  posix_fill_random(&v, sizeof(v));
  return v;
}

uint64_t posix_get_time_us(void)
{
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}
