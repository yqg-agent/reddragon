# Go 业务仓库沙箱镜像（从基础镜像派生）
ARG BASE_IMAGE=rd-sandbox-base:latest
FROM ${BASE_IMAGE}

# 请替换为企业私有化或境内合规只读 GOPROXY 地址
ARG GO_PROXY=https://goproxy.cn,direct
ENV GOPROXY=${GO_PROXY} \
    CGO_ENABLED=0 \
    GOFLAGS=-trimpath

USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
      golang \
    && rm -rf /var/lib/apt/lists/*
USER node
