# Fetch the xray-core binary for the target architecture (runs on the build host, so no emulation is needed).
FROM --platform=$BUILDPLATFORM alpine:3.20 AS xray
ARG TARGETARCH
ARG XRAY_VERSION=v26.11.9
RUN case "$TARGETARCH" in arm64) A=Xray-linux-arm64-v8a;; *) A=Xray-linux-64;; esac \
 && wget -qO /x.zip "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/$A.zip" \
 && unzip -o /x.zip xray -d /out

FROM python:3.12-alpine
ENV PYTHONUNBUFFERED=1 DATA_DIR=/data XRAY_BIN=/usr/local/bin/xray PORT=8765
COPY --from=xray --chmod=755 /out/xray /usr/local/bin/xray
COPY app /app
WORKDIR /app
EXPOSE 8765
VOLUME /data
CMD ["python", "-u", "server.py"]
