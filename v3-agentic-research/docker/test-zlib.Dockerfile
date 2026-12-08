FROM gcr.io/oss-fuzz-base/base-builder@sha256:feb9e59248ce2de645388db04986b84d668692e7723eca6104f935494866d679
RUN git init /src/zlib \
    && git -C /src/zlib fetch --depth=1 https://github.com/madler/zlib.git e3dc0a85b7032e98380dec011bc8f2c2ee0d8fca \
    && git -C /src/zlib checkout --detach FETCH_HEAD
COPY docker/test-zlib-build.sh /src/build.sh
COPY docker/test-zlib-harness.c /src/compress_fuzzer.c
RUN chmod 755 /src/build.sh
WORKDIR /src/zlib
