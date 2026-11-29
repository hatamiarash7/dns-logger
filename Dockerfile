FROM debian:trixie-slim AS build

WORKDIR /src

RUN test "$(dpkg --print-architecture)" = amd64 && \
    apt-get update && apt-get install -y --no-install-recommends \
    bpftool ca-certificates clang-19 curl gcc libc6-dev libbpf-dev libelf-dev make zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

# CO-RE needs reference types at build time and the running kernel's BTF at load time.
RUN curl -fsSLo vmlinux.h https://raw.githubusercontent.com/iovisor/bcc/329c4922402e3963f6ecff947a22e4d8df423d6c/libbpf-tools/x86/vmlinux_614.h && \
    echo '96c3e22993bb8ef7fbd9819e6436f3cce1750f01655521718a67b61685209194  vmlinux.h' | sha256sum -c -

COPY Makefile *.c *.h ./

RUN make build CLANG=clang-19 ARCH=x86 && strip dns_logger

FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends libbpf1 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=build /src/dns_logger /usr/local/bin/dns_logger

ENTRYPOINT ["/usr/local/bin/dns_logger"]
