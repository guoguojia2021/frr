ARG UBUNTU_VERSION=20.04
FROM ubuntu:$UBUNTU_VERSION

ARG DEBIAN_FRONTEND=noninteractive
ENV APT_KEY_DONT_WARN_ON_DANGEROUS_USAGE=DontWarn

ARG HTTP_PROXY
ARG HTTPS_PROXY
ENV HTTP_PROXY=${HTTP_PROXY}
ENV HTTPS_PROXY=${HTTPS_PROXY}
ENV http_proxy=${HTTP_PROXY}
ENV https_proxy=${HTTPS_PROXY}

# Enable universe repo for librtr-dev etc.
RUN apt-get update && \
    apt-get install -y software-properties-common && \
    add-apt-repository -y universe

# Update and install build requirements.
RUN apt-get update && apt-get upgrade -y && \
    apt-get install -y \
            autoconf \
            automake \
            bison \
            build-essential \
            cmake \
            curl \
            flex \
            gdb \
            git \
            install-info \
            iproute2 \
            iputils-ping \
            kmod \
            libc-ares-dev \
            libcap-dev \
            libelf-dev \
            libjson-c-dev \
            libpam0g-dev \
            libpcre2-dev \
            libprotobuf-c-dev \
            libreadline-dev \
            libsnmp-dev \
            libsqlite3-dev \
            libssl-dev \
            lsb-release \
            libtool \
            libmnl0 \
            libmnl-dev \
            make \
            net-tools \
            perl \
            pkgconf \
            protobuf-c-compiler \
            python3 \
            python3-dev \
            python3-pip \
            python3-sphinx \
            snmp \
            snmp-mibs-downloader \
            snmpd \
            sudo \
            tcpdump \
            texinfo \
            time \
            tini \
            tmux \
            tshark \
            valgrind \
            vim \
            wget \
            yodl \
    && \
    download-mibs && \
    wget --no-check-certificate https://raw.githubusercontent.com/FRRouting/frr-mibs/main/iana/IANA-IPPM-METRICS-REGISTRY-MIB -O /usr/share/snmp/mibs/iana/IANA-IPPM-METRICS-REGISTRY-MIB && \
    wget --no-check-certificate https://raw.githubusercontent.com/FRRouting/frr-mibs/main/ietf/SNMPv2-PDU -O /usr/share/snmp/mibs/ietf/SNMPv2-PDU && \
    wget --no-check-certificate https://raw.githubusercontent.com/FRRouting/frr-mibs/main/ietf/IPATM-IPMC-MIB -O /usr/share/snmp/mibs/ietf/IPATM-IPMC-MIB && \
    python3 -m pip install --trusted-host pypi.org --trusted-host pypi.python.org --trusted-host files.pythonhosted.org \
        wheel \
        'pytest>=6.2.4' 'pytest-xdist>=2.3.0' \
        'scapy>=2.4.5' \
        xmltodict && \
    python3 -m pip install --trusted-host pypi.org --trusted-host pypi.python.org --trusted-host files.pythonhosted.org \
        git+https://github.com/Exa-Networks/exabgp@0659057837cd6c6351579e9f0fa47e9fb7de7311

RUN if [ -n "$HTTP_PROXY" ]; then \
      git config --global http.proxy "$HTTP_PROXY" && \
      git config --global https.proxy "$HTTPS_PROXY"; \
    fi

# Install librtr-dev and libyang2-dev from FRR official apt repo
RUN mkdir -p /etc/apt/keyrings && \
    curl -s -o /etc/apt/keyrings/frrouting.gpg https://deb.frrouting.org/frr/keys.gpg && \
    echo deb '[signed-by=/etc/apt/keyrings/frrouting.gpg]' https://deb.frrouting.org/frr \
        $(lsb_release -s -c) "frr-stable" > /etc/apt/sources.list.d/frr.list && \
    apt-get update && apt-get install -y librtr-dev libyang2-dev libyang2-tools

RUN groupadd -r -g 92 frr && \
      groupadd -r -g 85 frrvty && \
      adduser --system --ingroup frr --home /home/frr \
              --gecos "FRR suite" --shell /bin/bash frr && \
      usermod -a -G frrvty frr && \
      useradd -d /var/run/exabgp/ -s /bin/false exabgp && \
      echo 'frr ALL = NOPASSWD: ALL' | tee /etc/sudoers.d/frr && \
      mkdir -p /home/frr && chown frr.frr /home/frr

# Install custom redis++/hiredis/nftnl packages
COPY tests/topotests/docker/buster_dep /home
RUN cd /home && \
    dpkg -i --force-overwrite *.deb && \
    ldconfig

RUN mkdir -p /var/run/frr /etc/frr
RUN chown -R frr:frr /etc/frr /var/run/frr

USER frr:frr

COPY --chown=frr:frr . /home/frr/frr/

# Build FRR — configure options aligned with debian/rules
RUN cd ~/frr && \
    ./bootstrap.sh && \
    ./configure \
       --prefix=/usr \
       --localstatedir=/var/run/frr \
       --sbindir=/usr/lib/frr \
       --sysconfdir=/etc/frr \
       --enable-vtysh \
       --enable-rpki \
       --enable-multipath=256 \
       --enable-user=frr \
       --enable-group=frr \
       --enable-vty-group=frrvty \
       --enable-snmp=agentx \
       --enable-fpm \
       --disable-protobuf \
       --disable-grpc \
       --disable-scripting \
       --with-pkg-extra-version=-clab && \
    make -j $(nproc) && \
    sudo make install

USER root:root

COPY docker/clab/docker-start /usr/sbin/docker-start
CMD ["/usr/sbin/docker-start"]
