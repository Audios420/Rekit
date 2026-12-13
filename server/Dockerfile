# rekit on a server: rekit, its built-in decompiler, the web window (rekit-web)
# and the optional tools Recover uses (including innoextract and 7-Zip, which
# unpack installers and archives), in one image.
#
#   docker build -f server/Dockerfile -t rekit-web .      (from the repo's top folder)
#
# Usually you don't run this by hand: server/docker-compose.yml builds it and
# puts Caddy (HTTPS) in front. See server/README.md.

ARG RUST_VERSION=1
ARG ILSPYCMD_VERSION=9.1.0.7988
ARG VINEFLOWER_VERSION=1.11.1
ARG PYCDC_REF=master
ARG JADX_VERSION=1.5.6
ARG APKTOOL_VERSION=3.0.3
ARG HERMES_DEC_VERSION=0.1.8

# ---------------------------------------------------------------- rekit itself
FROM rust:${RUST_VERSION}-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends g++ make cmake git && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY web web
COPY engine engine
COPY desktop/src/ai_core.rs desktop/src/agent_core.rs desktop/src/providers.rs desktop/src/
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
# Microsoft's .NET SDK image (Ubuntu 24.04): ilspycmd runs on it, and Make it
# build with Claude runs `dotnet build` on recovered C# projects. Claude Code
# (/usr/local/bin/claude) is the "Claude Code" agent in Settings > AI > Agents:
# sign it in once with server/claude-login.sh; its sign-in lives in the data
# volume (/data/secrets/claude-code), so it survives updates.
FROM mcr.microsoft.com/dotnet/sdk:8.0-noble
ARG VINEFLOWER_VERSION
ARG JADX_VERSION
ARG APKTOOL_VERSION
ARG HERMES_DEC_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-17-jdk-headless upx-ucl ca-certificates tini python3 python3-venv unzip \
      gcc g++ libc6-dev \
      innoextract 7zip curl \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/hermes-dec && /opt/hermes-dec/bin/pip install --no-cache-dir "hermes-dec==${HERMES_DEC_VERSION}" \
 && { { curl -fsSL https://claude.ai/install.sh | bash \
      && install -m 755 "$(readlink -f /root/.local/bin/claude)" /usr/local/bin/claude; } \
    || echo "WARNING: Claude Code could not be installed; the Claude Code agent won't be offered"; } \
 && rm -rf /root/.local/share/claude /root/.local/bin/claude /root/.claude /root/.claude.json /root/.cache \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin rekit \
 && mkdir -p /data && chown rekit:rekit /data
COPY --from=build /out/ /opt/rekit/
COPY --from=ilspy /opt/ilspy /opt/ilspy
ADD --chmod=644 https://github.com/Vineflower/vineflower/releases/download/${VINEFLOWER_VERSION}/vineflower-${VINEFLOWER_VERSION}.jar /opt/rekit/tools/vineflower.jar
# Android: jadx (APK -> Java, as an Android Studio project) and apktool (smali, resources).
ADD --chmod=644 https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip /tmp/jadx.zip
ADD --chmod=644 https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar /opt/rekit/tools/apktool.jar
RUN unzip -q /tmp/jadx.zip -d /opt/rekit/tools/jadx && rm /tmp/jadx.zip \
 && chmod 755 /opt/rekit/tools/jadx/bin/jadx
ENV PATH="/opt/rekit:/opt/ilspy:${PATH}" \
    DOTNET_ROOT=/usr/share/dotnet \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    REKIT_BIN=/opt/rekit/rekit \
    REKIT_PYCDC=/opt/rekit/tools/pycdc \
    REKIT_PYCDAS=/opt/rekit/tools/pycdas \
    REKIT_JAVA_DECOMPILER=/opt/rekit/tools/vineflower.jar \
    REKIT_JADX=/opt/rekit/tools/jadx/lib/jadx-${JADX_VERSION}-all.jar \
    REKIT_APKTOOL=/opt/rekit/tools/apktool.jar \
    REKIT_HERMES_DECOMPILER=/opt/hermes-dec/bin/hbc-decompiler \
    REKIT_DATA=/data \
    REKIT_BIND=0.0.0.0:8080 \
    REKIT_TRUST_PROXY=1 \
    CLAUDE_CONFIG_DIR=/data/secrets/claude-code \
    DISABLE_AUTOUPDATER=1
USER rekit
WORKDIR /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/rekit/rekit-web"]
