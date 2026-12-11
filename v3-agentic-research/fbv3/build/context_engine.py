"""Optional libFuzzer hook for live, evidence-weighted seed selection."""

import re

MARKER = b"FBV3CTX-NATIVE-1"

SOURCE = r'''
#line 1 "/fbv3/context_engine.c"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __cplusplus
extern "C" {
#endif
extern size_t LLVMFuzzerMutate(uint8_t *, size_t, size_t);
__attribute__((used)) static const char fbv3_context_marker[] = "FBV3CTX-NATIVE-1";
static char fbv3_context_names[128][65];
static unsigned long fbv3_context_weights[128];
static unsigned fbv3_context_count;
static time_t fbv3_context_checked;
static int fbv3_context_announced;
static void fbv3_context_refresh(const char *dir) {
    char path[4096], name[65], extra;
    unsigned long weight;
    time_t now = time(NULL);
    if (now == fbv3_context_checked) return;
    fbv3_context_checked = now;
    if (snprintf(path, sizeof(path), "%s/seeds.tsv", dir) >= (int)sizeof(path)) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    fbv3_context_count = 0;
    while (fbv3_context_count < 128 && fscanf(f, "%lu %64[0-9a-f]%c", &weight, name, &extra) == 3) {
        if (strlen(name) != 64 || extra != '\n' || !weight || weight > 65536) break;
        strcpy(fbv3_context_names[fbv3_context_count], name);
        fbv3_context_weights[fbv3_context_count++] = weight;
    }
    fclose(f);
}
__attribute__((weak)) size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned seed) {
    const char *dir = getenv("FBV3_CONTEXT_DIR");
    if (dir && (seed & 3u) == 0) {
        fbv3_context_refresh(dir);
        unsigned long total = 0;
        unsigned i;
        for (i = 0; i < fbv3_context_count; i++) total += fbv3_context_weights[i];
        if (total) {
            unsigned long choice = ((unsigned long)(seed >> 2) * 2654435761u) % total;
            for (i = 0; i + 1 < fbv3_context_count && choice >= fbv3_context_weights[i]; i++)
                choice -= fbv3_context_weights[i];
            char path[4096];
            if (snprintf(path, sizeof(path), "%s/inputs/%s", dir, fbv3_context_names[i]) < (int)sizeof(path)) {
                FILE *f = fopen(path, "rb");
                if (f) {
                    if (fseek(f, 0, SEEK_END) == 0) {
                        long length = ftell(f);
                        if (length >= 0 && (unsigned long)length <= max_size && fseek(f, 0, SEEK_SET) == 0) {
                            size_t n = fread(data, 1, (size_t)length, f);
                            if (n == (size_t)length) {
                                size = n;
                                if (!fbv3_context_announced) {
                                    fprintf(stderr, "FBV3_CONTEXT_NATIVE active\n");
                                    const char *event_path = getenv("FBV3_CONTEXT_EVENT");
                                    FILE *event = event_path ? fopen(event_path, "a") : NULL;
                                    if (event) { fprintf(event, "%s\n", fbv3_context_names[i]); fclose(event); }
                                    fbv3_context_announced = 1;
                                }
                            }
                        }
                    }
                    fclose(f);
                }
            }
        }
    }
    return LLVMFuzzerMutate(data, size, max_size);
}
#ifdef __cplusplus
}
#endif
'''


def instrument(source: str, *, enabled: bool, engine: str) -> str:
    if not enabled or engine != "libfuzzer" or re.search(r"\bLLVMFuzzerCustomMutator\s*\(", source):
        return source
    return source + "\n" + SOURCE


def available(binary) -> bool:
    with binary.open("rb") as stream:
        tail = b""
        while block := stream.read(1024 * 1024):
            if MARKER in tail + block:
                return True
            tail = block[-len(MARKER):]
    return False


def afl_available(build_out) -> bool:
    engine = build_out / "afl-fuzz"
    if not engine.is_file():
        return False
    with engine.open("rb") as stream:
        return b"Py_Initialize" in stream.read()
