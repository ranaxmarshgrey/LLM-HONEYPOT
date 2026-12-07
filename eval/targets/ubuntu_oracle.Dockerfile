# Ground-truth target: real Ubuntu 22.04 + OpenSSH (eval/targets, P-compare).
# Commands run here are the oracle the honeypots are scored against.
FROM ubuntu:22.04
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        openssh-server bsdmainutils coreutils procps iproute2 net-tools && \
    mkdir -p /run/sshd && \
    echo 'root:demo-local-42' | chpasswd && \
    useradd -m -s /bin/bash opsuser && echo 'opsuser:demo-local-42' | chpasswd && \
    sed -i 's/#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    sed -i 's/#\?Port .*/Port 2222/' /etc/ssh/sshd_config && \
    rm -rf /var/lib/apt/lists/*
EXPOSE 2222
CMD ["/usr/sbin/sshd", "-D", "-e"]
