# Go sandbox image (derived from base image)
ARG BASE_IMAGE=rd-sandbox-base:latest
FROM ${BASE_IMAGE}

# Replace with your private or compliant read-only GOPROXY mirror.
ARG GO_PROXY=https://goproxy.cn,direct
ENV GOPROXY=${GO_PROXY} \
    CGO_ENABLED=0 \
    GOFLAGS=-trimpath

USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
      golang \
    && rm -rf /var/lib/apt/lists/*
USER node
