#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <poll.h>
#include <time.h>
#include <sched.h>
#define MINITOR_DESCRIPTOR_BATCH_SIZE 16
#define MINITOR_DESCRIPTOR_TIMEOUT_SECONDS 15
#define MINITOR_DESCRIPTOR_POLL_MS 1
typedef struct { int index; } OnionRelay;
typedef struct {
  OnionRelay* relays[16]; int num_relays, sock_fd, using_cache_relay;
  uint8_t cache_identity[20]; uint64_t start;
} FetchDescriptorState;
typedef struct {
  pthread_mutex_t mutex; pthread_cond_t changed;
  void* items[9]; int head, count;
} Queue;
#define Q_INIT {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, {0}, 0, 0}
static Queue fetch_relays_queue=Q_INIT, insert_relays_queue=Q_INIT;
static int mode, starts, completed, closes, nextfd=10;
static uint64_t clock_us;
static int put(Queue* q, void* pointer)
{
  pthread_mutex_lock(&q->mutex);
  while(q->count==9) pthread_cond_wait(&q->changed,&q->mutex);
  q->items[(q->head+q->count)%9]=*(void**)pointer; ++q->count;
  pthread_cond_broadcast(&q->changed); pthread_mutex_unlock(&q->mutex); return 1;
}
static int take(Queue* q, void* pointer, int blocking)
{
  pthread_mutex_lock(&q->mutex);
  while(!q->count && blocking) pthread_cond_wait(&q->changed,&q->mutex);
  if(!q->count) {pthread_mutex_unlock(&q->mutex); sched_yield(); return 0;}
  *(void**)pointer=q->items[q->head]; q->head=(q->head+1)%9; --q->count;
  pthread_cond_broadcast(&q->changed); pthread_mutex_unlock(&q->mutex); return 1;
}
#define MINITOR_ENQUEUE_BLOCKING(q,p) put(&(q),p)
#define MINITOR_DEQUEUE_BLOCKING(q,p) take(&(q),p,1)
#define MINITOR_DEQUEUE_MS(q,p,ms) take(&(q),p,0)
#define MINITOR_TASK_DELETE(x) pthread_exit(NULL)
#define MINITOR_GET_TIME() __atomic_add_fetch(&clock_us,100000, __ATOMIC_RELAXED)
#define pdMS_TO_TICKS(x) (x)
static void vTaskDelay(int ms) {(void)ms;sched_yield();}
static int fake_close(int fd) {assert(fd>=10);__atomic_add_fetch(&closes,1,__ATOMIC_RELAXED);return 0;}
#define close fake_close
static int d_start_descriptor_fetch(FetchDescriptorState* s)
{
  __atomic_add_fetch(&starts,1,__ATOMIC_RELAXED);
  if(mode==1) return -1;
  s->sock_fd=__atomic_add_fetch(&nextfd,1,__ATOMIC_RELAXED);
  s->start=MINITOR_GET_TIME(); return 0;
}
static int d_finish_descriptor_fetch(FetchDescriptorState* s)
{
  fake_close(s->sock_fd); s->sock_fd=-1;
  if(mode==2) return -1;
  __atomic_add_fetch(&completed,s->num_relays,__ATOMIC_RELAXED); return 0;
}
static int fake_poll(struct pollfd* p,nfds_t n,int ms)
{
  (void)ms; int ready=0;
  if(mode==5) {errno=EBADF;return -1;}
  for(nfds_t i=0;i<n;++i)
  {
    p[i].revents=0;
    if(p[i].fd>=0 && mode!=3) {p[i].revents= mode==4 ? POLLERR : POLLIN; ++ready;}
  }
  sched_yield(); return ready;
}
#define poll fake_poll
/* EXTRACTED_WORKER */
static void* worker(void* p) {v_handle_relay_fetch(p);return NULL;}
static int inserted, sentinels;
static void* consumer(void* unused)
{
  (void)unused; OnionRelay* p;
  while(sentinels<2)
  {
    take(&insert_relays_queue,&p,1);
    if(!p) ++sentinels;
    else {++inserted;free(p);}
  }
  return NULL;
}
int main(int argc,char** argv)
{
  assert(argc==3); int total=atoi(argv[1]); mode=atoi(argv[2]);
  pthread_t workers[2], insert;
  assert(pthread_create(&insert,NULL,consumer,NULL)==0);
  for(int i=0;i<2;++i) assert(pthread_create(&workers[i],NULL,worker,NULL)==0);
  for(int i=0;i<total;++i)
  {
    OnionRelay* p=malloc(sizeof(*p)); assert(p);p->index=i;put(&fetch_relays_queue,&p);
  }
  OnionRelay* p=NULL;put(&fetch_relays_queue,&p);put(&fetch_relays_queue,&p);
  for(int i=0;i<2;++i) pthread_join(workers[i],NULL);
  pthread_join(insert,NULL);
  assert(sentinels==2 && fetch_relays_queue.count==0 && insert_relays_queue.count==0);
  if(mode==0)
  {
    assert(!d_fetch_failed()); assert(inserted==total && completed==total);
    assert(starts <= (total+15)/16+1); assert(closes==starts);
  }
  else {assert(d_fetch_failed()); assert(inserted==0); assert(starts<=12);}
  printf("total=%d mode=%d starts=%d inserted=%d sentinels=%d\n",total,mode,starts,inserted,sentinels);
  return 0;
}
