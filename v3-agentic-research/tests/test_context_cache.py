"""Exercise the native seed cache's resource and eviction boundaries in C."""

import hashlib
import os
import re
import shutil
import subprocess
import sys

import pytest

from fbv3.build.context_cache import SOURCE


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("clang"), reason="needs Linux clang")
def test_context_scheduling_does_not_add_fuzzer_coverage_edges(tmp_path):
    from fbv3.build.context_engine import instrument
    source, llvm = tmp_path / "target.c", tmp_path / "target.ll"
    source.write_text(instrument("#include <stdint.h>\n#include <stddef.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *p,size_t n) { return n ? p[0] : 0; }\n",
        enabled=True, engine="libfuzzer"))
    subprocess.run(["clang", "-O0", "-fsanitize=fuzzer-no-link,address", "-S", "-emit-llvm",
                    str(source), "-o", str(llvm)], check=True, capture_output=True, text=True)
    functions = dict(re.findall(r"(?ms)^define [^\n]*@([^\s(]+)\([^\n]*\)[^{]*\{(.*?)^\}", llvm.read_text()))
    assert "@__sanitizer_cov_" in functions["LLVMFuzzerTestOneInput"]
    own = [body for name, body in functions.items()
           if name == "LLVMFuzzerCustomMutator" or name.startswith("fbv3_context_")]
    assert own and all("@__sanitizer_cov_" not in body and "__sancov_gen_" not in body for body in own)
    assert any("@__asan_report_" in body for body in own), "memory-safety instrumentation was also disabled"


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("clang"), reason="needs Linux clang")
@pytest.mark.parametrize("language", ["c", "c++"])
def test_native_cache_preserves_bytes_and_obeys_both_limits(tmp_path, language):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    def seed(data):
        sha = hashlib.sha256(data).hexdigest()
        (inputs / sha).write_bytes(data)
        return sha
    names = [seed(b"a" * (6 << 20)), seed(b"b" * (3 << 20)), seed(b""),
             seed(b"oversize" * ((9 << 20) // 8))]
    names += [seed(number.to_bytes(2, "big")) for number in range(140)]
    driver = SOURCE + r'''
#include <assert.h>
#include <unistd.h>
static FBV3ContextCache cache;
static void remove_seed(const char *dir, const char *name) {
    char path[4096];
    assert(snprintf(path,sizeof(path),"%s/inputs/%s",dir,name)<(int)sizeof(path));
    assert(unlink(path)==0);
}
int main(int argc, char **argv) {
    assert(argc>6);
    unsigned char *out=(unsigned char*)malloc(FBV3_CONTEXT_CACHE_BYTES);
    assert(out); size_t n=999;
    assert(fbv3_context_cache_read(&cache,argv[1],argv[2],out,FBV3_CONTEXT_CACHE_BYTES,&n));
    assert(n==(6u<<20) && out[0]=='a' && out[n-1]=='a');
    remove_seed(argv[1],argv[2]);
    assert(fbv3_context_cache_read(&cache,argv[1],argv[2],out,FBV3_CONTEXT_CACHE_BYTES,&n));
    n=999; out[0]=42;
    assert(!fbv3_context_cache_read(&cache,argv[1],argv[2],out,2,&n));
    assert(n==999 && out[0]==42);
    assert(fbv3_context_cache_read(&cache,argv[1],argv[3],out,FBV3_CONTEXT_CACHE_BYTES,&n));
    assert(n==(3u<<20) && out[0]=='b' && cache.bytes<=(8u<<20));
    assert(!fbv3_context_cache_read(&cache,argv[1],argv[2],out,FBV3_CONTEXT_CACHE_BYTES,&n));
    assert(fbv3_context_cache_read(&cache,argv[1],argv[4],out,0,&n) && n==0);
    remove_seed(argv[1],argv[4]);
    assert(fbv3_context_cache_read(&cache,argv[1],argv[4],out,0,&n) && n==0);
    assert(!fbv3_context_cache_read(&cache,argv[1],argv[5],out,FBV3_CONTEXT_CACHE_BYTES+1,&n));
    for(int i=6;i<argc;i++) {
        assert(fbv3_context_cache_read(&cache,argv[1],argv[i],out,2,&n) && n==2);
        remove_seed(argv[1],argv[i]);
        assert(cache.bytes<=FBV3_CONTEXT_CACHE_BYTES);
    }
    assert(!fbv3_context_cache_read(&cache,argv[1],argv[6],out,2,&n));
    assert(fbv3_context_cache_read(&cache,argv[1],argv[argc-1],out,2,&n) && n==2);
    unsigned count=0;
    for(unsigned i=0;i<FBV3_CONTEXT_CACHE_SLOTS;i++) count+=!!cache.entries[i].name[0];
    assert(count==128);
    fbv3_context_cache_clear(&cache); assert(cache.bytes==0);
    free(out); return 0;
}
'''
    source, binary = tmp_path / "cache.c", tmp_path / "cache"
    source.write_text(driver)
    subprocess.run(["clang", "-x", language, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", str(source), "-o", str(binary)],
                   check=True, capture_output=True, text=True)
    result = subprocess.run([str(binary), str(tmp_path), *names], capture_output=True,
                            text=True, timeout=30, env={**os.environ,"ASAN_OPTIONS":"detect_leaks=0"})
    assert result.returncode == 0, result.stdout + result.stderr
