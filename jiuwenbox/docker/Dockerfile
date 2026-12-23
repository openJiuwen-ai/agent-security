ARG BASE_IMAGE=openeuler/openeuler:24.03
FROM ${BASE_IMAGE} AS base

# Optional build-time mirrors/overrides for reproducible enterprise builds:
#   BASE_IMAGE=openeuler/openeuler:24.03@sha256:<digest>
#   PIP_INDEX_URL=https://pypi.example.com/simple
#   YUM_BASEURL=http://mirror.example.com   (replaces the repo host, keeps paths)
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ARG YUM_BASEURL=""

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN if [ -n "${YUM_BASEURL}" ]; then \
        sed -i -e '/^mirrorlist=/d' -e '/^metalink=/d' /etc/yum.repos.d/openEuler.repo && \
        sed -i -E "s#https?://[^/]+/#${YUM_BASEURL%/}/#g" /etc/yum.repos.d/openEuler.repo; \
    fi

RUN echo "sslverify=false" >> /etc/yum.conf
RUN echo "insecure" >> ~/.curlrc
RUN sed -i 's/gpgcheck=1/gpgcheck=0/g' /etc/yum.conf /etc/yum.repos.d/openEuler.repo

RUN yum makecache
# JDK 17 uses the headless + devel pair (BiSheng OpenJDK 17 on openEuler 24.03):
# headless gives `java` without X11 deps, devel gives `javac`/`jar`.
# Verified on 205 (aarch64).
RUN yum install -y \
        bubblewrap \
        iproute \
        iptables \
        iptables-nft \
        nftables \
        ca-certificates \
        nodejs \
        python3-pip \
        git \
        vim \
        unzip \
        java-17-openjdk-headless \
        java-17-openjdk-devel \
    && yum clean all \
    && rm -rf /var/cache/yum

# JAVA_HOME points at the stable, version-independent symlink
# (/usr/lib/jvm/java-17-openjdk -> /etc/alternatives/java_sdk_17_openjdk -> the
# versioned dir), so minor JDK upgrades do not break the path. java/javac/jar
# are also on PATH via /usr/bin alternatives, but prepending $JAVA_HOME/bin
# makes the JDK the authoritative one.
ENV JAVA_HOME=/usr/lib/jvm/java-17-openjdk
ENV PATH="${JAVA_HOME}/bin:${PATH}"

WORKDIR /app


FROM base AS builder
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

COPY pyproject.toml uv.lock README.md ./
COPY src ./src

RUN pip install --break-system-packages \
        --index-url "${PIP_INDEX_URL}" \
        build==1.6.1 setuptools==84.2.1 wheel==0.48.0 uv==0.14.0 \
    && uv export --frozen --no-dev --no-emit-project --extra docker \
        --output-file /tmp/requirements.lock \
    && python3 -m build --wheel --no-isolation

FROM base AS final
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

COPY --from=builder /tmp/requirements.lock /tmp/requirements.lock
COPY --from=builder /app/dist /tmp/dist
COPY src/jiuwenbox/configs /app/configs

RUN pip install --break-system-packages --require-hashes \
        --index-url "${PIP_INDEX_URL}" \
        -r /tmp/requirements.lock \
    && pip install --break-system-packages \
        --index-url "${PIP_INDEX_URL}" \
        /tmp/dist/jiuwenbox-*.whl \
    && rm -rf /tmp/requirements.lock /tmp/dist

RUN ln -s /usr/bin/python3 /usr/bin/python

EXPOSE 8321
EXPOSE 8322

RUN groupadd -g 1001 app && useradd -u 1001 -g app -m -s /bin/bash app

# 默认走 HTTP; UDS 模式由调用方覆盖 JIUWENBOX_LISTEN, 例如
# `docker run -e JIUWENBOX_LISTEN=unix:///run/jiuwenbox/jiuwenbox.sock \
#             -v /tmp/jiuwenbox-sock:/run/jiuwenbox jiuwenbox`。
ENV JIUWENBOX_LISTEN=http://0.0.0.0:8321
CMD ["python3", "-m", "jiuwenbox.server.launcher"]
