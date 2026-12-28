# Build from the root of the AFLNet repository:
#   docker build -f tutorials/ngircd/Dockerfile -t aflnet-ngircd .
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get -y update && \
    apt-get -y install \
    build-essential \
    graphviz-dev \
    libcap-dev \
    pkg-config \
    git \
    autoconf \
    automake && \
    rm -rf /var/lib/apt/lists/*

# Build AFLNet from this checkout. afl-gcc is enough, so llvm_mode is not built
COPY . /opt/aflnet
WORKDIR /opt/aflnet
RUN make clean all

ENV WORKDIR="/opt"
ENV AFLNET="/opt/aflnet"
ENV PATH="${PATH}:${AFLNET}"
ENV AFL_PATH="${AFLNET}"
ENV AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
    AFL_SKIP_CPUFREQ=1

# Download and compile ngIRCd
WORKDIR /opt
RUN git clone https://github.com/ngircd/ngircd.git && \
    cd ngircd && \
    git checkout rel-29 && \
    ./autogen.sh && \
    CC=afl-gcc ./configure && \
    AFL_USE_ASAN=1 make clean all

WORKDIR /opt/ngircd
CMD ["/bin/bash"]
