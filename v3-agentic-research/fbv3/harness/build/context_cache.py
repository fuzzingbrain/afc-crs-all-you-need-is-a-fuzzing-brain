"""Bounded process-local cache for immutable, content-addressed context inputs."""

from fbv3.harness.build.context_sha256 import SOURCE as SHA256_SOURCE

SOURCE = r'''
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__has_feature)
#if __has_feature(coverage_sanitizer)
#define FBV3_CONTEXT_NOCOV __attribute__((no_sanitize("coverage")))
#endif
#endif
#ifndef FBV3_CONTEXT_NOCOV
#define FBV3_CONTEXT_NOCOV
#endif
''' + SHA256_SOURCE + r'''
#define FBV3_CONTEXT_CACHE_SLOTS 128u
#define FBV3_CONTEXT_CACHE_BYTES (8u * 1024u * 1024u)
typedef struct {
    char name[65];
    unsigned char *data;
    size_t size;
    uint64_t used;
} FBV3ContextCacheEntry;
typedef struct {
    FBV3ContextCacheEntry entries[FBV3_CONTEXT_CACHE_SLOTS];
    size_t bytes;
    uint64_t clock;
} FBV3ContextCache;
static inline FBV3_CONTEXT_NOCOV void fbv3_context_cache_drop(FBV3ContextCache *cache, unsigned index) {
    FBV3ContextCacheEntry *entry = &cache->entries[index];
    if (entry->data) {
        cache->bytes -= entry->size ? entry->size : 1;
        free(entry->data);
    }
    memset(entry, 0, sizeof(*entry));
}
static inline FBV3_CONTEXT_NOCOV unsigned fbv3_context_cache_oldest(FBV3ContextCache *cache, int occupied_only) {
    unsigned selected = FBV3_CONTEXT_CACHE_SLOTS;
    for (unsigned i = 0; i < FBV3_CONTEXT_CACHE_SLOTS; i++) {
        if (!cache->entries[i].name[0]) {
            if (!occupied_only) return i;
            continue;
        }
        if (selected == FBV3_CONTEXT_CACHE_SLOTS ||
                cache->entries[i].used < cache->entries[selected].used) selected = i;
    }
    return selected;
}
static inline FBV3_CONTEXT_NOCOV void fbv3_context_cache_clear(FBV3ContextCache *cache) {
    for (unsigned i = 0; i < FBV3_CONTEXT_CACHE_SLOTS; i++)
        fbv3_context_cache_drop(cache, i);
}
static inline FBV3_CONTEXT_NOCOV int fbv3_context_cache_read(FBV3ContextCache *cache, const char *dir,
        const char *name, unsigned char *output, size_t maximum, size_t *size) {
    for (unsigned i = 0; i < FBV3_CONTEXT_CACHE_SLOTS; i++) {
        FBV3ContextCacheEntry *entry = &cache->entries[i];
        if (entry->name[0] && strcmp(entry->name, name) == 0) {
            entry->used = ++cache->clock;
            if (entry->size > maximum) return 0;
            if (entry->size) memcpy(output, entry->data, entry->size);
            *size = entry->size;
            return 1;
        }
    }
    char path[4096];
    if (snprintf(path, sizeof(path), "%s/inputs/%s", dir, name) >= (int)sizeof(path)) return 0;
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    long length = -1;
    if (fseek(file, 0, SEEK_END) == 0) length = ftell(file);
    if (length < 0 || (unsigned long)length > maximum ||
            (unsigned long)length > FBV3_CONTEXT_CACHE_BYTES || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return 0;
    }
    size_t count = (size_t)length, allocation = count ? count : 1;
    while (cache->bytes + allocation > FBV3_CONTEXT_CACHE_BYTES)
        fbv3_context_cache_drop(cache, fbv3_context_cache_oldest(cache, 1));
    unsigned char *data = (unsigned char *)malloc(allocation);
    if (!data) { fclose(file); return 0; }
    if (fread(data, 1, count, file) != count || fgetc(file) != EOF || ferror(file)) {
        fclose(file); free(data); return 0;
    }
    fclose(file);
    if (!fbv3_context_sha256_matches(data, count, name)) { free(data); return 0; }
    unsigned selected = fbv3_context_cache_oldest(cache, 0);
    fbv3_context_cache_drop(cache, selected);
    FBV3ContextCacheEntry *entry = &cache->entries[selected];
    strcpy(entry->name, name);
    entry->data = data; entry->size = count; entry->used = ++cache->clock;
    cache->bytes += allocation;
    if (count) memcpy(output, data, count);
    *size = count;
    return 1;
}
'''
