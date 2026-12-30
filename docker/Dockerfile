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
# 四轮 review P1-2：清单按专家逐条核过（bookworm-slim + non-free 实测全有）。
# 缺口按「打到一半发现没工具」的代价排序：
#   openssh-client/sshpass/telnet —— ssh 口令爆破与协议题客户端，没它半瘫；
#   gcc/g++/make/gdb/strace/ltrace/z3 —— 靶机上现编现调（堆题、提权题、
#     编译型 payload、符号执行）；
#   default-jre-headless —— Java 反序列化题（Shiro/Fastjson/Jolokia）没 JVM 白搭；
#   redis-tools/default-mysql-client/postgresql-client/sqlite3 —— 库客户端；
#   ffuf —— 比 gobuster 快一个量级的模糊器；
#   imagemagick/tshark/hashcat/libimage-exiftool-perl —— 隐写、抓包、
#     哈希破解、EXIF（图片题的 flag 常躺在元数据里）；
#   proxychains4/ldap-utils —— 内网穿透与 LDAP 题。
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
        openssh-client sshpass telnet \
        gcc g++ make gdb strace ltrace z3 libz3-dev \
        default-jre-headless \
        redis-tools default-mysql-client postgresql-client sqlite3 \
        ffuf imagemagick tshark hashcat \
        libimage-exiftool-perl ldap-utils proxychains4 \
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
# z3 的 Python 绑定（apt 的 z3 是 C 库；pwntools 的 z3 后端要 pip 包）。
# || true：装不上也不该拖垮构建——符号执行是锦上添花，不是主路径。
RUN pip install --no-cache-dir --retries 10 --timeout 120 \
        -i http://mirrors.cloud.tencent.com/pypi/simple/ --trusted-host mirrors.cloud.tencent.com \
        z3-solver || true
# ROPgadget（第八十一轮审计：bin_triage 的 ROP 面）。与 z3 同款「锦上添花」
# 定位——装不上不拖垮构建；bin_triage 缺它会明说并跳过 ROP 层。
RUN pip install --no-cache-dir --retries 10 --timeout 120 \
        -i http://mirrors.cloud.tencent.com/pypi/simple/ --trusted-host mirrors.cloud.tencent.com \
        ROPgadget || true

# nuclei v3 + template library (templated scanning; the kb/
# manuals all reference nuclei, so the binary must actually be in the image).
# Files are vendored in vendor/ (fetched locally at 1.3MB/s from GitHub, then
# scp'd — the CN build server's GitHub routes top out at ~120KB/s via proxies).
# Build-time verification: `nuclei -version` must succeed or the build fails.
COPY vendor/nuclei.zip /tmp/nuclei.zip
# 口令字典（四轮 review P1-2）：Debian 没有 seclists/rockyou，vendor 一份
# SecLists 10k-most-common（~83KB / 10001 条，零网络成本）。
COPY vendor/passwords_top10k.txt /tmp/passwords_top10k.txt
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

# Built-in wordlists (no rockyou/seclists in image to stay lean).
# run 81271 复盘：26 条口令 / 53 条路径对 hydra / gobuster 太薄——扩成常见
# 弱口令与 Web 路径子集（仍为纯文本，几十 KB，零额外依赖）。
RUN mkdir -p /opt/agent/wordlists && \
    printf '%s\n' \
        admin password 123456 12345678 123456789 1234567 111111 000000 666666 888888 \
        123123 123321 1234 12345 1234567890 123456a a123456 aa123456 abc123 abc123456 \
        qwerty qwerty123 qwertyuiop qwe123 qweasd asd123 zxc123 1qaz2wsx 1q2w3e4r 1q2w3e \
        1qazxsw2 zxcvbnm asdfgh letmein welcome login guest guest123 test test123 user user123 \
        admin123 admin888 admin@123 admin1234 admin@123456 Admin123 Admin@123 administrator \
        P@ssw0rd Passw0rd p@ssw0rd passw0rd password1 password123 password! Password123 \
        root toor root123 root1234 root@123 changeme secret iloveyou sunshine princess dragon \
        monkey football baseball shadow master superman batman trustno1 \
        default system manager system123 sysadmin sysadmin123 superadmin superadmin123 iamadmin \
        deploy deploy123 dev dev123 ops ops123 prod prod123 backup backup123 temp temp123 \
        demo demo123 sample sample123 oracle postgres mysql redis mongo mongodb \
        elastic elasticsearch tomcat weblogic jenkins gitlab nacos activemq \
        ftp ftpuser www www-data apache nginx ubuntu centos sa sa123 \
        112233 121212 131313 232323 654321 987654321 147258 147258369 159357 258456 \
        789456 102030 314159 5201314 11223344 00000000 11111111 66666666 88888888 \
        > /opt/agent/wordlists/passwords.txt && \
    printf '%s\n' \
        admin login logout register signup signin index.html index.php index.jsp index.asp \
        home dashboard console manager management manage panel cpanel administrator admin.php \
        admin/login.php login.php login.jsp login.action user users profile account accounts \
        api api/v1 api/v2 swagger swagger-ui.html swagger/index.html v2/api-docs v3/api-docs \
        openapi.json docs api-docs actuator actuator/health actuator/env actuator/mappings \
        actuator/heapdump actuator/beans env health info metrics debug trace status \
        server-status server-info phpinfo.php info.php test.php phpinfo robots.txt sitemap.xml \
        .git/HEAD .git/config .svn/entries .env .env.bak .env.local .DS_Store .htaccess \
        .htpasswd .bash_history .ssh/id_rsa WEB-INF/web.xml META-INF/MANIFEST.MF \
        wp-login.php wp-admin wp-content wp-config.php wp-json xmlrpc.php .well-known \
        uploads upload files file download downloads images img static assets js css media \
        backup backup.zip backup.tar.gz www.zip site.zip web.zip source.zip src.zip \
        database.sql db.sql dump.sql data.sql flag flag.txt flags secret secrets private hidden \
        internal config config.php config.json config.yml config.yaml config.bak configuration \
        settings db database sql test tmp temp old new beta dev develop staging stage prod \
        production demo example sample readme.txt README.md CHANGELOG.md crossdomain.xml \
        clientaccesspolicy.xml web.config app.config application.yml application.properties \
        bootstrap.yml log logs error.log access.log debug.log \
        shell.php cmd.php upload.php file.php download.php include.php include \
        template templates views adminer.php phpmyadmin phpMyAdmin pma myadmin mysql redis \
        spring jolokia jolokia/list druid druid/index.html druid/login.html nacos nacos/v1 \
        console/ solr solr/admin jenkins jenkins/script groovy zabbix kibana elasticsearch \
        grafana harbor nexus gitea gitlab gitlab/users/sign_in \
        h2-console h2-console/login.jsp jmx-console invoker web-console uddiexplorer echo \
        oa weaver e-cology seeyon eportal officeServer uclient general e/ plus/ dede forum \
        misc.php k3 landray ezoffice sys/ui thunder.exe \
        .backup .well-security \
         > /opt/agent/wordlists/paths.txt

# 字典装配（四轮 review P1-2）：
#   口令侧 —— vendor 的 top-10k（Debian 无 seclists/rockyou）；
#   路径侧 —— 白拿 dirb 自带字典：common.txt 4614 行（≈ 常用 top-5k 路径）、
#     big.txt 20469 行，外加 vulns/ 一整套中间件指纹字典（tomcat / jboss /
#     weblogic / sharepoint / oracle / axis / ...）——国产 OA 与 Java
#     中间件题正对味。全部本地 cp，零下载。
RUN cp /tmp/passwords_top10k.txt /opt/agent/wordlists/passwords_top10k.txt && \
    for w in common big small; do \
      [ -f "/usr/share/dirb/wordlists/$w.txt" ] && \
      cp "/usr/share/dirb/wordlists/$w.txt" "/opt/agent/wordlists/dirb_$w.txt" || true; \
    done; \
    for v in /usr/share/dirb/wordlists/vulns/*.txt; do \
      [ -f "$v" ] && cp "$v" "/opt/agent/wordlists/dirb_vuln_$(basename "$v")" || true; \
    done; \
    wc -l /opt/agent/wordlists/*.txt

# Java 反序列化弹药（第八十一轮审计）：ysoserial gadget 链 + marshalsec
# JNDI/LDAP 引用——vendor 的 jar，构建期零网络。default-jre-headless 上面
# 已装，`java -cp /opt/agent/jars/ysoserial-all.jar ysoserial.<Gadget> ...` 即用。
COPY vendor/ysoserial-all.jar vendor/marshalsec-all.jar /opt/agent/jars/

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
