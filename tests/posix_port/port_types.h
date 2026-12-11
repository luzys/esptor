#ifndef MINITOR_PORT_TYPES
#define MINITOR_PORT_TYPES

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

typedef pthread_mutex_t* MinitorMutex;

typedef struct port_timer_t {
  pthread_mutex_t lock;
  pthread_cond_t cond;
  pthread_t thread;
  long long ms;
  int running;
  int stop_flag;
  int repeat;
  void* data;
  void (*function)(struct port_timer_t*);
} port_timer_t;
typedef port_timer_t* MinitorTimer;

typedef struct port_queue_t {
  void** buffer;
  int capacity;
  int size;
  int in;
  int out;
  pthread_mutex_t mutex;
  pthread_cond_t cond_full;
  pthread_cond_t cond_empty;
} port_queue_t;
typedef port_queue_t* MinitorQueue;

typedef pthread_t MinitorTask;

#endif
