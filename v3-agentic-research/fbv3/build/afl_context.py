"""Build the optional AFL++ C mutation stage in the target's own toolchain."""

from pathlib import Path

LIBRARY = "afl/libfbv3_context.so"

SOURCE = r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define CAP (8u * 1024u * 1024u)
typedef struct {
    unsigned char *out;
    char names[128][65];
    unsigned weights[128], count, energy_count, announced;
    unsigned energy_weights[128];
    unsigned long long energy_hashes[128], energy_sizes[128];
    uint32_t random;
    time_t checked;
} Context;
static uint32_t next(Context *c) {
    uint32_t x=c->random; x^=x<<13; x^=x>>17; x^=x<<5;
    return c->random=x;
}
static uint64_t hash_bytes(const unsigned char *p, size_t n) {
    uint32_t h=0xffffffffu;
    for(size_t i=0;i<n;i++) {
        h^=p[i];
        for(unsigned bit=0;bit<8;bit++) h=(h>>1)^(0xedb88320u & (0u-(h&1u)));
    }
    return h^0xffffffffu;
}
static void refresh(Context *c) {
    const char *dir=getenv("FBV3_CONTEXT_DIR");
    time_t now=time(NULL);
    if(!dir || now==c->checked) return;
    c->checked=now;
    char path[4096], name[65], end;
    unsigned weight;
    if(snprintf(path,sizeof(path),"%s/seeds.tsv",dir)>=(int)sizeof(path)) return;
    FILE *f=fopen(path,"r");
    if(f) {
        c->count=0;
        while(c->count<128 && fscanf(f,"%u %64[0-9a-f]%c",&weight,name,&end)==3) {
            if(strlen(name)!=64 || end!='\n' || !weight || weight>65536) break;
            strcpy(c->names[c->count],name); c->weights[c->count++]=weight;
        }
        fclose(f);
    }
    if(snprintf(path,sizeof(path),"%s/energy.tsv",dir)>=(int)sizeof(path)) return;
    f=fopen(path,"r");
    if(f) {
        unsigned long long hash,size;
        c->energy_count=0;
        while(c->energy_count<128 && fscanf(f,"%u %llx %llu",&weight,&hash,&size)==3) {
            if(!weight || weight>65536 || size>CAP) break;
            unsigned i=c->energy_count++;
            c->energy_weights[i]=weight; c->energy_hashes[i]=hash; c->energy_sizes[i]=size;
        }
        fclose(f);
    }
}
void *afl_custom_init(void *afl, unsigned seed) {
    (void)afl;
    Context *c=calloc(1,sizeof(*c));
    if(!c) return NULL;
    c->out=malloc(CAP); c->random=seed ? seed : 1;
    if(!c->out) { free(c); return NULL; }
    return c;
}
unsigned afl_custom_fuzz_count(void *data, const unsigned char *buf, size_t size) {
    Context *c=data; refresh(c);
    uint64_t hash=hash_bytes(buf,size);
    for(unsigned i=0;i<c->energy_count;i++)
        if(c->energy_sizes[i]==size && c->energy_hashes[i]==hash)
            return c->energy_weights[i]>16 ? 16 : c->energy_weights[i];
    return 1;
}
void afl_custom_splice_optout(void *data) { (void)data; }
size_t afl_custom_fuzz(void *data, unsigned char *buf, size_t size,
                      unsigned char **output, unsigned char *other,
                      size_t other_size, size_t maximum) {
    (void)other; (void)other_size;
    Context *c=data; refresh(c);
    if(maximum>CAP) maximum=CAP;
    if(size>maximum) size=maximum;
    memcpy(c->out,buf,size);
    if(c->count && (next(c)&3u)==0) {
        unsigned total=0,i=0;
        for(i=0;i<c->count;i++) total+=c->weights[i];
        unsigned choice=next(c)%total;
        for(i=0;i+1<c->count && choice>=c->weights[i];i++) choice-=c->weights[i];
        char path[4096]; const char *dir=getenv("FBV3_CONTEXT_DIR");
        if(dir && snprintf(path,sizeof(path),"%s/inputs/%s",dir,c->names[i])<(int)sizeof(path)) {
            FILE *f=fopen(path,"rb");
            if(f) {
                if(fseek(f,0,SEEK_END)==0) {
                    long n=ftell(f);
                    if(n>=0 && (unsigned long)n<=maximum && fseek(f,0,SEEK_SET)==0
                       && fread(c->out,1,(size_t)n,f)==(size_t)n) {
                        size=(size_t)n;
                        if(!c->announced) {
                            fprintf(stderr,"FBV3_CONTEXT_AFL active\n");
                            const char *event_path=getenv("FBV3_CONTEXT_EVENT");
                            FILE *event=event_path ? fopen(event_path,"a") : NULL;
                            if(event) { fprintf(event,"%s\n",c->names[i]); fclose(event); }
                            c->announced=1;
                        }
                    }
                }
                fclose(f);
            }
        }
    }
    if(size) c->out[next(c)%size]^=(unsigned char)(1u<<(next(c)&7u));
    else if(maximum) { c->out[0]=(unsigned char)next(c); size=1; }
    *output=c->out;
    return size;
}
void afl_custom_deinit(void *data) {
    Context *c=data; if(c) { free(c->out); free(c); }
}
'''


def selection_hash(data: bytes) -> int:
    # Only a scheduling hint; SHA-256 remains the evidence/input identity.
    import zlib
    return zlib.crc32(data)


def prepare(root: Path, image: str, *, run_id: str, timeout_s: int) -> bool:
    from fbv3.sandbox import docker
    directory = root / "afl"
    directory.mkdir(exist_ok=True)
    (directory / "mutator.c").write_text(SOURCE)
    command = ["docker", "run", "--rm", "--entrypoint", "sh", "--network", "none",
        *docker.label_args(run_id, "build"), *docker.resource_args(512, 1),
        "--user", docker.uid_gid(), *docker.bind_mount(directory, "/context"), image,
        "-c", "cc -shared -fPIC -O2 -Wall -Wextra /context/mutator.c -o /context/libfbv3_context.so"]
    result = docker.run_container(command, timeout=timeout_s)
    (directory / "build.log").write_bytes(result.stdout + result.stderr)
    return result.returncode == 0 and (root / LIBRARY).is_file()
