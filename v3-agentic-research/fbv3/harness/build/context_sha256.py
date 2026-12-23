"""Dependency-free SHA-256 for first-load verification of native context seeds."""

SOURCE = r'''
static inline FBV3_CONTEXT_NOCOV uint32_t fbv3_context_ror(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}
static FBV3_CONTEXT_NOCOV void fbv3_context_sha256_block(uint32_t state[8], const unsigned char block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (unsigned i=0;i<16;i++) {
        const unsigned char *p=block+4*i;
        w[i]=((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
    }
    for (unsigned i=16;i<64;i++) {
        uint32_t a=w[i-15], b=w[i-2];
        w[i]=w[i-16]+(fbv3_context_ror(a,7)^fbv3_context_ror(a,18)^(a>>3))+
             w[i-7]+(fbv3_context_ror(b,17)^fbv3_context_ror(b,19)^(b>>10));
    }
    uint32_t a=state[0],b=state[1],c=state[2],d=state[3];
    uint32_t e=state[4],f=state[5],g=state[6],h=state[7];
    for (unsigned i=0;i<64;i++) {
        uint32_t t1=h+(fbv3_context_ror(e,6)^fbv3_context_ror(e,11)^fbv3_context_ror(e,25))+
                    ((e&f)^((~e)&g))+k[i]+w[i];
        uint32_t t2=(fbv3_context_ror(a,2)^fbv3_context_ror(a,13)^fbv3_context_ror(a,22))+
                    ((a&b)^(a&c)^(b&c));
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;
    state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
}
static FBV3_CONTEXT_NOCOV int fbv3_context_sha256_matches(const unsigned char *data, size_t count,
                                                        const char *expected) {
    if (strlen(expected)!=64) return 0;
    uint32_t state[8]={0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                       0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    size_t offset=0;
    while (count-offset>=64) {
        fbv3_context_sha256_block(state,data+offset);
        offset+=64;
    }
    unsigned char tail[128]={0};
    size_t rest=count-offset, padded=rest<56 ? 64 : 128;
    if (rest) memcpy(tail,data+offset,rest);
    tail[rest]=0x80;
    uint64_t bits=(uint64_t)count*8u;
    for (unsigned i=0;i<8;i++) tail[padded-1-i]=(unsigned char)(bits>>(8*i));
    fbv3_context_sha256_block(state,tail);
    if (padded==128) fbv3_context_sha256_block(state,tail+64);
    static const char hex[]="0123456789abcdef";
    for (unsigned i=0;i<32;i++) {
        unsigned byte=(state[i/4]>>(24-8*(i%4)))&255u;
        if (expected[2*i]!=hex[byte>>4] || expected[2*i+1]!=hex[byte&15]) return 0;
    }
    return 1;
}
'''
