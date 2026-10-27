ARG UBUNTU_VERSION=22.04
FROM ubuntu:$UBUNTU_VERSION

ARG DEBIAN_FRONTEND=noninteractive

ARG HTTP_PROXY
ARG HTTPS_PROXY
ENV HTTP_PROXY=${HTTP_PROXY}
ENV HTTPS_PROXY=${HTTPS_PROXY}
ENV http_proxy=${HTTP_PROXY}
ENV https_proxy=${HTTPS_PROXY}

# Update and install build requirements.
# This has to come first: everything below (googletest, FRR itself) needs
# make/git/cmake/sudo, none of which exist in the bare ubuntu base image.
RUN apt update && apt upgrade -y && \
    # Basic build requirements from documentation
    apt-get install -y \
            autoconf \
            automake \
            bison \
            build-essential \
            flex \
            git \
            install-info \
            libc-ares-dev \
            libcap-dev \
            libelf-dev \
            libjson-c-dev \
            libpam0g-dev \
            libreadline-dev \
            libsnmp-dev \
            libsqlite3-dev \
            lsb-release \
            libtool \
            make \
            perl \
            pkgconf \
            python3-dev \
            python3-sphinx \
            screen \
            texinfo \
            tmux \
            libmnl0 libmnl-dev \
    && \
    # Protobuf build requirements
    apt-get install -y \
        libprotobuf-c-dev \
        protobuf-c-compiler \
    && \
    # Libyang2 extra build requirements
    apt-get install -y \
        cmake \
        libpcre2-dev \
    && \
    # GRPC extra build requirements
    apt-get install -y \
        libgrpc-dev \
        libgrpc++-dev \
        protobuf-compiler-grpc \
    && \
    # Runtime/triage/testing requirements
    apt-get install -y \
        curl \
        gdb \
        kmod \
        iproute2 \
        iputils-ping \
        liblua5.3-dev \
        libssl-dev \
        lua5.3 \
        net-tools \
        python3 \
        python3-pip \
        snmp \
        snmp-mibs-downloader \
        snmpd \
        sudo \
        time \
        tshark \
        valgrind \
        yodl \
      && \
    download-mibs && \
    # The three MIBs download-mibs does not ship. Neither source works
    # everywhere: raw.githubusercontent is unreachable from the CI build
    # network (it returns 443), and the internal OSS bucket is not reachable
    # from every dev machine. So they back each other up and only a failure of
    # both fails the build. `|| exit 1` is what makes that true -- a for loop
    # exits with the status of its last iteration, so a wget failure on an
    # earlier MIB would otherwise be masked.
    mibs_oss=https://alinos-hangzhou.oss-cn-hangzhou.aliyuncs.com/topotest_dep/mibs && \
    mibs_gh=https://raw.githubusercontent.com/FRRouting/frr-mibs/main && \
    for m in iana/IANA-IPPM-METRICS-REGISTRY-MIB ietf/SNMPv2-PDU ietf/IPATM-IPMC-MIB; do \
        wget "$mibs_oss/$m" -O "/usr/share/snmp/mibs/$m" || \
        wget "$mibs_gh/$m" -O "/usr/share/snmp/mibs/$m" || exit 1; \
    done && \
    rm -f /usr/lib/python3.*/EXTERNALLY-MANAGED && \
    python3 -m pip install wheel && \
    python3 -m pip install protobuf grpcio grpcio-tools && \
    python3 -m pip install 'pytest>=6.2.4' 'pytest-xdist>=2.3.0' && \
    python3 -m pip install pytest-html && \
    python3 -m pip install 'scapy>=2.4.5' && \
    python3 -m pip install xmltodict && \
    python3 -m pip install 'jinja2<3.1'

RUN apt-get install -y mininet && \
    python3 -m pip install 'exabgp==4.2.21'

ARG UID=1010
RUN groupadd -r -g 92 frr && \
      groupadd -r -g 85 frrvty && \
      adduser --system --ingroup frr --home /home/frr \
              --gecos "FRR suite" -u $UID --shell /bin/bash frr && \
      usermod -a -G frrvty frr && \
      useradd -d /var/run/exabgp/ -s /bin/false exabgp && \
      echo 'frr ALL = NOPASSWD: ALL' | tee /etc/sudoers.d/frr && \
      mkdir -p /home/frr && chown frr.frr /home/frr

# Install FRR built packages
RUN mkdir -p /etc/apt/keyrings && \
    curl -s -o /etc/apt/keyrings/frrouting.gpg https://deb.frrouting.org/frr/keys.gpg && \
    echo deb '[signed-by=/etc/apt/keyrings/frrouting.gpg]' https://deb.frrouting.org/frr \
        $(lsb_release -s -c) "frr-stable" > /etc/apt/sources.list.d/frr.list && \
    apt-get update && apt-get install -y librtr-dev libyang2-dev libyang2-tools

# Install local deb dependencies
COPY tests/topotests/docker/buster_dep /home
RUN cd /home && \
    dpkg -i *.deb || true && \
    apt-get install -f -y

USER frr:frr

COPY --chown=frr:frr . /home/frr/frr/

# googletest, pinned to v1.16.0 so the image is reproducible (the v1.16.x
# branch moves). v1.16 requires C++17, which gcc 11 on 22.04 provides by
# default but gcc 9 on 20.04 does not.
#
# Sources, in order of preference:
#
#   1. ~/frr/googletest -- a source tree already in the build context.
#   2. The internal OSS bucket. The bucket serves googletest/ as a directory of
#      individual objects and denies ListObjects to anonymous callers, so a
#      recursive download (ossutil cp -r, wget -r) cannot enumerate it; the
#      tarball of the same tree is fetched instead. Verified reachable from the
#      CI docker build network, which is why it ranks above github.
#   3. git clone from github, which is the last resort rather than the default
#      because github.com is filtered on the CI build network: the clone dies
#      with "GnuTLS recv error (-110)" after 90s while apt, PyPI and the OSS
#      bucket in the same build all succeed. It is kept so a workstation build
#      still works if the bucket ever goes away.
#
# The tarball has the repository root at its top level and no .git, so it
# extracts straight into /tmp/googletest and leaves no nested checkout behind.
# Its filename carries the version, so it has to be bumped together with
# GTEST_GIT_REF below; the unversioned googletest.tar.gz does not exist in the
# bucket and answers 404.
#
# Built under /tmp, not in the tree or in /usr/src: this step runs as frr, which
# cannot write to /usr/src, and a build directory left inside ~/frr would put a
# nested git checkout in the context of every image built from this tree.
ARG GTEST_OSS_URL=https://alinos-hangzhou.oss-cn-hangzhou.aliyuncs.com/googletest/googletest-1.16.0.tar.gz
ARG GTEST_GIT_URL=https://github.com/google/googletest.git
ARG GTEST_GIT_REF=v1.16.0
RUN cd ~/frr && \
    if [ -d googletest ]; then \
        cp -a googletest /tmp/googletest ; \
    elif mkdir -p /tmp/googletest && \
         curl -fsSL --retry 3 "$GTEST_OSS_URL" | tar -xz -C /tmp/googletest && \
         test -f /tmp/googletest/CMakeLists.txt; then \
        echo "googletest: fetched from $GTEST_OSS_URL" ; \
    else \
        echo "googletest: OSS fetch failed, falling back to git" >&2 ; \
        rm -rf /tmp/googletest ; \
        git clone --depth 1 --branch "$GTEST_GIT_REF" \
            "$GTEST_GIT_URL" /tmp/googletest ; \
    fi && \
    cmake -S /tmp/googletest -B /tmp/googletest-build && \
    cmake --build /tmp/googletest-build -j"$(nproc)" && \
    sudo cmake --install /tmp/googletest-build && \
    rm -rf /tmp/googletest /tmp/googletest-build googletest

RUN cd ~/frr && \
    ./bootstrap.sh && \
    ./configure \
       --prefix=/usr \
       --sysconfdir=/etc \
       --localstatedir=/var \
       --sbindir=/usr/lib/frr \
       --enable-werror \
       --enable-address-sanitizer \
       --enable-dev-build \
       --enable-gtest \
       --enable-mgmtd-test-be-client \
       --enable-rpki \
       --enable-sharpd \
       --enable-multipath=64 \
       --enable-kernel-only-dataplane \
       --enable-user=frr \
       --enable-group=frr \
       --enable-config-rollbacks \
       --enable-grpc \
       --enable-vty-group=frrvty \
       --enable-snmp=agentx \
       --enable-scripting \
       --with-pkg-extra-version=-my-manual-build && \
    make -j $(nproc) && \
    sudo make install

# gtest-only image: nothing starts automatically, there is no CMD.
# zebra/subdir.am builds libzebra.a and the zebra daemon together: the archive
# holds every zebra object except main.o, and the daemon is main.o linked
# against it. The gtest binaries link the same archive and supply their own
# main(), so zebra is compiled once either way and the daemon binary is present.
#
# WORKDIR is pinned to tests/gtest because the test binaries read their fixtures
# through relative paths ("resources/..."). `make install` does not ship
# resources/ (EXTRA_DIST only), so the copies under /usr/lib/frr are not usable.
#
# No CMD, so /bin/bash is inherited from the base image:
#   docker run -it <img>       -> shell in tests/gtest, run ./gtest_<name> by hand
#   docker run -it -d <img>    -> keep it up for docker exec
WORKDIR /home/frr/frr/tests/gtest
