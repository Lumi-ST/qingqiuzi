# TSecBench agent image — curated toolkit, target < 3GB gzipped.
#
# Build:   docker build -f docker/Dockerfile -t tsec-agent:latest .
# Export:  docker save tsec-agent:latest | gzip > agent.tar.gz
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    AGENT_WORKDIR=/work \
    AGENT_STATE_DIR=/work/.state

# Domestic mirrors (build servers in CN; deb.debian.org/pypi.org are slow/unstable there).
# NOTE: http:// — the slim base has no ca-certificates yet, so https would fail TLS.
# Package integrity is still enforced: apt verifies GPG signatures, pip uses --trusted-host.
# bookworm-slim uses deb822 format (/etc/apt/sources.list.d/debian.sources); older images use sources.list
RUN for f in /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources; do \
        [ -f "$f" ] && sed -i -e 's|http://deb.debian.org/debian-security|http://mirrors.aliyun.com/debian-security|g' \
                              -e 's|http://security.debian.org/debian-security|http://mirrors.aliyun.com/debian-security|g' \
                              -e 's|http://deb.debian.org/debian|http://mirrors.aliyun.com/debian|g' \
                              -e 's|http://security.debian.org|http://mirrors.aliyun.com/debian-security|g' \
                              "$f" || true; \
    done
# Enable non-free(-firmware) components: nikto lives in non-free in bookworm.
# deb822 form uses a "Components:" line; traditional sources.list lists suites inline.
RUN sed -i -E 's/^(Components:.*)$/\1 non-free non-free-firmware/' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true; \
    sed -i -E 's/(bookworm[^ ]* (main|contrib))/\1 non-free non-free-firmware/g; s/( main)$/ main contrib non-free non-free-firmware/' /etc/apt/sources.list 2>/dev/null || true

# Core toolkit — every package below is verified present in bookworm (main/non-free).
# NOTE: radare2 & upx-ucl were dropped: they are NOT in bookworm (removed from the suite);
# binary/pwn work is covered by pwntools + binutils + file below.
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip \
        curl wget jq git ca-certificates \
        nmap sqlmap gobuster dirb nikto whatweb masscan \
        hydra john unzip \
        netcat-openbsd socat tcpdump iproute2 iputils-ping dnsutils \
        openvpn \
        smbclient \
        binwalk file binutils \
        tmux procps \
    && rm -rf /var/lib/apt/lists/*

# Python offensive libraries in a venv (avoids PEP 668 system-pip blocks).
# Split into layers so a transient mirror reset on one doesn't discard the other's cached progress;
# retries/timeout guard against flaky CN mirrors.
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"
RUN pip install --no-cache-dir --retries 10 --timeout 120 \
        -i http://mirrors.cloud.tencent.com/pypi/simple/ --trusted-host mirrors.cloud.tencent.com \
        pwntools
RUN pip install --no-cache-dir --retries 10 --timeout 120 \
        -i http://mirrors.cloud.tencent.com/pypi/simple/ --trusted-host mirrors.cloud.tencent.com \
        impacket requests pyyaml

# nuclei v3 + template library (templated scanning; the kb/
# manuals all reference nuclei, so the binary must actually be in the image).
# Files are vendored in vendor/ (fetched locally at 1.3MB/s from GitHub, then
# scp'd — the CN build server's GitHub routes top out at ~120KB/s via proxies).
# Build-time verification: `nuclei -version` must succeed or the build fails.
COPY vendor/nuclei.zip /tmp/nuclei.zip
# NOTE: plain `install` (not a for-loop test) — a trailing false test in the
# loop would poison the && chain's exit status and fail the build.
RUN cd /tmp && unzip -o nuclei.zip && \
    install -m 755 nuclei /usr/local/bin/nuclei && \
    rm -f nuclei.zip && \
    nuclei -version
COPY vendor/templates.tar.gz /tmp/templates.tar.gz
# NOTE: /opt/agent is created by the COPY kb/ step further down, which runs
# AFTER this layer — mkdir it here first or mv has no destination parent.
RUN mkdir -p /work /opt/agent && cd /tmp && tar xzf templates.tar.gz && \
    mv nuclei-templates-main /opt/agent/nuclei-templates && \
    rm -f templates.tar.gz && \
    ln -sf /opt/agent/nuclei-templates /root/nuclei-templates && \
    ln -sf /opt/agent/nuclei-templates /work/nuclei-templates

# Small built-in wordlists (no rockyou/seclists in image to stay lean)
RUN mkdir -p /opt/agent/wordlists && \
    printf '%s\n' admin password 123456 root toor test 12345678 qwerty \
        password123 admin123 letmein welcome login P@ssw0rd \
        user guest oracle postgres mysql redis secret changeme \
        default system manager administrator > /opt/agent/wordlists/passwords.txt && \
    printf '%s\n' admin login index.html config.php .env .git/HEAD backup.zip \
        www.zip site.zip database.sql db.sql phpinfo.php info.php test.php \
        robots.txt sitemap.xml server-status actuator health swagger-ui.html \
        api api/v1 console debug uploads static assets js css img flag \
        backup .backup old private hidden secret internal dashboard wp-login.php \
        .svn/entries WEB-INF/web.xml .DS_Store thunder.exe \
        shell.php cmd.php upload.php file.php download.php include \
        .well-security .bash_history .ssh/id_rsa > /opt/agent/wordlists/paths.txt

COPY src/ /opt/agent/src/
# Offline skill/knowledge base (GTFOBins recipes, payload collections, 6 pentest
# skill packs, 1072-entry index — vendored from the lcl-tsecbench-100 full-score
# project's kb/). Queried at runtime by the kb_lookup tool; default path
# /opt/agent/kb, override with AGENT_KB_DIR.
COPY kb/ /opt/agent/kb/
# 报表页生成器（run_report.py）：挂载 /work 后可在容器内一键出 HTML 报表
COPY tools/ /opt/agent/tools/
# 两个镜像共用同一套工具链 / 知识库 / 代码，只差驾驶方式：
#   默认   = 腾讯平台版（开机自动解题、平台对账、崩了自动重启）
#   渗透版 = 公司内部版（PENTEST_TARGET 打一枪出报告；无 TTY 时进工作台）
#     docker build -f docker/Dockerfile \
#       --build-arg ENTRYPOINT_SCRIPT=entrypoint-pentest.sh \
#       -t qingqiuzi-pentest:latest .
# COPY 的缓存键含被匹配文件本身，换入口只重跑本层与其后三层——前面
# 那些 apt / pip / nuclei / kb 层照样复用，两个镜像因此共享体积。
ARG ENTRYPOINT_SCRIPT=entrypoint.sh
COPY docker/${ENTRYPOINT_SCRIPT} /opt/agent/entrypoint.sh
# 配置兜底：只烤 .env.example（模板，无密钥）——真实 .env 由平台配对挂载
# /work/.env（优先级更高）或 run_local 的 -e 注入，tar 包本身不带密钥
# （config.py "credential-free by design"）。显式文件名保证缺失时构建不炸。
COPY .env.example /opt/agent/.env.example
RUN chmod +x /opt/agent/entrypoint.sh && \
    mkdir -p /work && \
    ln -sf /opt/agent/wordlists /usr/share/wordlists 2>/dev/null || true

WORKDIR /work
ENTRYPOINT ["/opt/agent/entrypoint.sh"]
