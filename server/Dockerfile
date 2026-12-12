# rekit on a server: rekit, its built-in decompiler, the web window (rekit-web)
# and the optional tools Recover uses, in one image.
#
#   docker build -f server/Dockerfile -t rekit-web .      (from the repo's top folder)
#
# Usually you don't run this by hand: server/docker-compose.yml builds it and
# puts Caddy (HTTPS) in front. See server/README.md.

ARG RUST_VERSION=1
ARG ILSPYCMD_VERSION=9.1.0.7988
ARG VINEFLOWER_VERSION=1.11.1
ARG PYCDC_REF=master

# ---------------------------------------------------------------- rekit itself
FROM rust:${RUST_VERSION}-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends g++ make cmake git && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY web web
COPY engine engine
COPY desktop/src/ai_core.rs desktop/src/ai_core.rs
COPY desktop/ui desktop/ui
COPY server/Cargo.toml server/Cargo.lock* server/
COPY server/src server/src
COPY server/web server/web
RUN cargo build --release --features disasm \
 && cargo build --release --manifest-path engine/Cargo.toml \
 && cargo build --release --manifest-path server/Cargo.toml
RUN mkdir -p /out/specs \
 && cp target/release/rekit engine/target/release/rekit-decomp server/target/release/rekit-web /out/ \
 && cp -r engine/specs/. /out/specs/

# pycdc: Python bytecode -> source, for Recover on PyInstaller .exe / .pyc.
ARG PYCDC_REF
RUN git clone https://github.com/zrax/pycdc /pycdc && cd /pycdc && git checkout "$PYCDC_REF" \
 && cmake -DCMAKE_BUILD_TYPE=Release . && make -j"$(nproc)" pycdc pycdas \
 && mkdir -p /out/tools && cp pycdc pycdas /out/tools/

# ---------------------------------------------------------------- ILSpy (.NET -> C#)
FROM mcr.microsoft.com/dotnet/sdk:8.0-noble AS ilspy
ARG ILSPYCMD_VERSION
RUN dotnet tool install --tool-path /opt/ilspy ilspycmd --version "$ILSPYCMD_VERSION"

# ---------------------------------------------------------------- what runs
# Microsoft's .NET runtime image (Ubuntu 24.04) carries what ilspycmd needs.
FROM mcr.microsoft.com/dotnet/runtime:8.0-noble
ARG VINEFLOWER_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-17-jre-headless upx-ucl ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin rekit \
 && mkdir -p /data && chown rekit:rekit /data
COPY --from=build /out/ /opt/rekit/
COPY --from=ilspy /opt/ilspy /opt/ilspy
ADD --chmod=644 https://github.com/Vineflower/vineflower/releases/download/${VINEFLOWER_VERSION}/vineflower-${VINEFLOWER_VERSION}.jar /opt/rekit/tools/vineflower.jar
ENV PATH="/opt/rekit:/opt/ilspy:${PATH}" \
    DOTNET_ROOT=/usr/share/dotnet \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    REKIT_BIN=/opt/rekit/rekit \
    REKIT_PYCDC=/opt/rekit/tools/pycdc \
    REKIT_PYCDAS=/opt/rekit/tools/pycdas \
    REKIT_JAVA_DECOMPILER=/opt/rekit/tools/vineflower.jar \
    REKIT_DATA=/data \
    REKIT_BIND=0.0.0.0:8080 \
    REKIT_TRUST_PROXY=1
USER rekit
WORKDIR /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/rekit/rekit-web"]
