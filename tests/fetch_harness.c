/* Host adapter for the ACTUAL functions extracted from patched consensus.c.
 * OpenSSL supplies SHA1 only; transport and time are deterministic test doubles. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <openssl/sha.h>

#define MINITOR_TAG "test"
#define MINITOR_LOG(tag, ...) do { if (getenv("FETCH_TEST_LOG")) { fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } while(0)
#define ID_LENGTH 20
#define MINITOR_DESCRIPTOR_BATCH_SIZE 32
#define MINITOR_DESCRIPTOR_TIMEOUT_SECONDS 15
#define MINITOR_MUTEX_TAKE_BLOCKING(x) ((void)0)
#define MINITOR_MUTEX_GIVE(x) ((void)0)
#define MINITOR_GET_TIME() ((uint64_t)1000000)
typedef SHA_CTX wc_Sha;
static int wc_InitSha(wc_Sha* c) { return SHA1_Init(c) == 1 ? 0 : -1; }
static int wc_ShaUpdate(wc_Sha* c, const unsigned char* p, unsigned int n)
{ return SHA1_Update(c,p,n) == 1 ? 0 : -1; }
static int wc_ShaFinal(wc_Sha* c, unsigned char* out)
{ if (SHA1_Final(out,c) != 1) return -1; return wc_InitSha(c); }
static void wc_ShaFree(wc_Sha* c) { (void)c; }
typedef struct { uint8_t identity[20], digest[20], master_key[32], ntor_onion_key[32]; } OnionRelay;
typedef struct {
  OnionRelay* relays[MINITOR_DESCRIPTOR_BATCH_SIZE];
  int num_relays, sock_fd, using_cache_relay;
  uint8_t cache_identity[20]; uint64_t start;
} FetchDescriptorState;
static int fetch_speed_sample;
static uint64_t fastest_fetch_time = UINT64_MAX;
static uint8_t fastest_identity[20];
static char captured[2048];
static size_t captured_length;
static const char* body;
static size_t body_length, body_offset, chunk_size;
static int send_interrupt, send_zero, closed;
static int d_get_suitable_dir_addr(struct sockaddr_in* a, char* ip, uint8_t* id)
{ memset(a,0,sizeof(*a)); strcpy(ip,"127.0.0.1"); memset(id,1,20); return 1; }
static int fake_socket(int a,int b,int c) { (void)a;(void)b;(void)c; return 23; }
static int fake_setsockopt(int a,int b,int c,const void* d,socklen_t e)
{ (void)a;(void)b;(void)c;(void)d;(void)e; return 0; }
static int fake_connect(int a,const struct sockaddr* b,socklen_t c)
{ (void)a;(void)b;(void)c; return 0; }
static ssize_t fake_send(int fd,const void* p,size_t n,int flags)
{
  (void)fd;(void)flags;
  if (send_interrupt) { send_interrupt=0; errno=EINTR; return -1; }
  if (send_zero) return 0;
  if (n>7) n=7;
  assert(captured_length+n<sizeof(captured));
  memcpy(captured+captured_length,p,n); captured_length+=n; return (ssize_t)n;
}
static ssize_t fake_recv(int fd,void* out,size_t n,int flags)
{
  (void)fd;(void)flags;
  if (n>chunk_size) n=chunk_size;
  if (n>body_length-body_offset) n=body_length-body_offset;
  memcpy(out,body+body_offset,n); body_offset+=n; return (ssize_t)n;
}
static int fake_close(int fd) { assert(fd==23); ++closed; return 0; }
#define socket fake_socket
#define setsockopt fake_setsockopt
#define connect fake_connect
#define send fake_send
#define recv fake_recv
#define close fake_close

/* EXTRACTED_FUNCTIONS */

int main(int argc,char** argv)
{
  FetchDescriptorState state={0};
  OnionRelay relays[32]={0};
  uint8_t expected[32][64];
  int i, j, result;
  assert(argc>=3);
  if (strcmp(argv[1],"request")==0)
  {
    state.num_relays=atoi(argv[2]);
    for(i=0;i<state.num_relays && i<32;++i)
    {
      state.relays[i]=&relays[i];
      for(j=0;j<20;++j) relays[i].digest[j]=(uint8_t)(i+j);
    }
    send_interrupt=1;
    send_zero=argc>3;
    result=d_start_descriptor_fetch(&state);
    if(state.num_relays<1 || state.num_relays>32 || send_zero) assert(result==-1);
    else { assert(result==0); fwrite(captured,1,captured_length,stdout); }
    return 0;
  }
  FILE* f=fopen(argv[1],"rb"); assert(f);
  unsigned char count; assert(fread(&count,1,1,f)==1); assert(count>0 && count<=32);
  state.num_relays=count; state.sock_fd=23; state.using_cache_relay=1;
  for(i=0;i<count;++i)
  {
    state.relays[i]=&relays[i];
    assert(fread(relays[i].identity,1,20,f)==20);
    assert(fread(relays[i].digest,1,20,f)==20);
    assert(fread(expected[i],1,64,f)==64);
  }
  long start=ftell(f); fseek(f,0,SEEK_END); long end=ftell(f); fseek(f,start,SEEK_SET);
  body_length=(size_t)(end-start); char* data=malloc(body_length+1); assert(data);
  assert(fread(data,1,body_length,f)==body_length); fclose(f); body=data;
  chunk_size=(size_t)atoi(argv[2]); assert(chunk_size);
  result=d_finish_descriptor_fetch(&state);
  assert(result==atoi(argv[3])); assert(closed==1); assert(state.sock_fd==-1);
  if(result==0)
  {
    assert(fetch_speed_sample==1);
    for(i=0;i<count;++i)
    {
      assert(memcmp(relays[i].master_key,expected[i],32)==0);
      assert(memcmp(relays[i].ntor_onion_key,expected[i]+32,32)==0);
    }
  }
  else assert(fetch_speed_sample==0);
  free(data); return 0;
}
