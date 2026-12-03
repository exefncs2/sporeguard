# SporeGuard — Linux 系統日誌與對外埠異常巡檢容器（唯讀掛載 /var/log/journal 即可巡檢 Linux 宿主機）
FROM registry.fedoraproject.org/fedora-minimal:45

RUN microdnf install -y --setopt=install_weak_deps=False \
        python3 \
        systemd \
        iproute \
    && microdnf clean all

LABEL org.opencontainers.image.title="SporeGuard"
LABEL org.opencontainers.image.description="Zero-dependency Python 3 Linux host log & listening port anomaly scanner paired with SporeVault & SporeFlow"
LABEL org.opencontainers.image.source="https://github.com/exefncs2/sporeguard"
LABEL org.opencontainers.image.licenses="MIT"

COPY spore-guard.py /usr/local/bin/spore-guard.py
RUN chmod 0755 /usr/local/bin/spore-guard.py

ENTRYPOINT ["/usr/bin/python3", "/usr/local/bin/spore-guard.py"]
CMD ["--scan"]
