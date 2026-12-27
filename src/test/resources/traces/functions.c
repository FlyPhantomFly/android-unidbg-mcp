/* The source of the traces in this directory. They were recorded with trace_to_file and module_name; the second part is a library of
   its own, for misc.txt and sort.txt. Built with NDK 29:
   clang --target=aarch64-linux-android24 (or armv7a-linux-androideabi24) -O2 -shared -fPIC, and for the first part also
   -nostdlib -fno-vectorize -fno-slp-vectorize -fno-unroll-loops. crc_init ran before crc. */
#include <stdint.h>
#include <stddef.h>
static const uint8_t sbox[256]={
#define R(i) (uint8_t)((i)*167+13)
#define R4(i) R(i),R(i+1),R(i+2),R(i+3)
#define R16(i) R4(i),R4(i+4),R4(i+8),R4(i+12)
#define R64(i) R16(i),R16(i+16),R16(i+32),R16(i+48)
R64(0),R64(64),R64(128),R64(192)};
static uint32_t crct[256];
__attribute__((visibility("default"),noinline)) void crc_init(void){for(uint32_t i=0;i<256;i++){uint32_t c=i;for(int k=0;k<8;k++)c=c&1?0xEDB88320u^(c>>1):c>>1;crct[i]=c;}}
__attribute__((visibility("default"),noinline)) uint32_t crc(const uint8_t*p){uint32_t c=~0u;while(*p)c=crct[(c^*p++)&255]^(c>>8);return ~c;}
__attribute__((visibility("default"),noinline)) uint32_t sub(const uint8_t*p){uint8_t s[16];uint32_t h=0;for(int i=0;i<16;i++)s[i]=p[i%5];for(int r=0;r<10;r++)for(int i=0;i<16;i++)s[i]=sbox[s[i]^r]^s[(i+1)&15];for(int i=0;i<16;i++)h=h*31+s[i];return h;}
/* a bytecode VM with a computed goto: push, add, xor, mul, jnz, dec, halt */
static const uint8_t prog[]={0,7,0,3,1,0,5,2,3,5,4,0xF7,6};
__attribute__((visibility("default"),noinline)) uint32_t vm(uint32_t n){
 static const void*const op[]={&&push,&&add,&&xr,&&mul,&&jnz,&&dec,&&halt};
 volatile uint32_t st[32];int sp=0;uint32_t acc=1;const uint8_t*pc=prog;st[0]=0;
#define NEXT goto *op[*pc++]
 NEXT;
push:st[++sp&31]=*pc++;NEXT;
add:{uint32_t a=st[sp--&31];st[sp&31]+=a;NEXT;}
xr:{uint32_t a=st[sp--&31];st[sp&31]^=a;NEXT;}
mul:acc=acc*33+st[sp--&31];NEXT;
dec:n--;NEXT;
jnz:{int8_t d=(int8_t)*pc++;if(n)pc+=d;NEXT;}
halt:return acc;}
__attribute__((visibility("default"),noinline)) int nest(int a,int b){volatile int t=0;for(int i=0;i<a;i++)for(int j=0;j<b;j++)t+=i^j;return t;}

/* ---- second library ---- */
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <stdatomic.h>
#define X __attribute__((visibility("default"),noinline))
X int64_t ldsw(const int32_t*p,int i){int64_t t=0;for(int k=0;k<4;k++)t+=p[(i+k)&3];return t;}
static int tab[4]={-1,2,-3,4};
X int64_t misc(const char*s){char b[300];memset(b,0,sizeof b);int n=strlen(s);memcpy(b,s,n);_Atomic int a=n;atomic_fetch_add(&a,5);unsigned v=0;for(int i=0;i<256;i++)v+=(unsigned char)b[i];
 int m=n>3?n:3;int64_t r=ldsw(tab,a)+m;char o[64];snprintf(o,64,"%d-%s",(int)r,s);return v*31+r+(o[0]==0)+(getpid()?1:0)+strlen(o);}
X uint32_t neon(const uint8_t*p){uint32_t t=0;uint8_t o[64];for(int i=0;i<64;i++)o[i]=p[i&7]^(i*3);for(int i=0;i<64;i++)t+=o[i]*i;return t;}
X uint32_t tea(uint32_t a,uint32_t b){uint32_t s=0;for(int i=0;i<32;i++){s+=0x9e3779b9;a+=((b<<4)+1)^(b+s)^((b>>5)+2);b+=((a<<4)+3)^(a+s)^((a>>5)+4);}return a^b;}
static int cmp(const void*a,const void*b){return *(int*)a-*(int*)b;}
X int srt(int n){int v[16];for(int i=0;i<16;i++)v[i]=(i*n+7)%23;qsort(v,16,4,cmp);return v[3]*100+v[12];}
