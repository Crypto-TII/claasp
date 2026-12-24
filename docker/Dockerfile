# Ubuntu 22.04
FROM ubuntu@sha256:3ba65aa20f86a0fad9df2b2c259c613df006b2e6d0bfcc8a146afb8c525a9751 AS claasp-base

ARG DEBIAN_FRONTEND=noninteractive
ARG COPY_CLAASP_LIBRARY=false
ARG INSTALL_CLAASP_LIBRARY=false
ARG TARGETARCH
ARG JOBS=4

# Install dependencies with apt-get
RUN apt-get -q update && \
    apt-get install --no-install-recommends -y \
    libboost-program-options-dev \
    libsqlite3-dev \
    libstdc++-9-dev \
    ca-certificates \
    gfortran \
    gcc \
    g++ \
    openssl \
    sudo \
    zlib1g-dev \
    autoconf \
    build-essential \
    cmake \
    git \
    gperf \
    wget \
    chromium-browser \
    chromium-chromedriver \
    dieharder=3.31.1.2-1build1 \
    latexmk=1:4.76-1 \
    python3-cryptominisat=5.8.0+dfsg1-2 \
    sagemath=9.5-4 \
    z3=4.8.12-1

COPY docker/sitecustomize.py /usr/lib/python3.10/sitecustomize.py

WORKDIR /opt

RUN set -eux; \
    cd /opt; \
    if [ "$TARGETARCH" = "arm64" ]; then \
        wget -q https://packages.gurobi.com/10.0/gurobi10.0.0_armlinux64.tar.gz; \
        tar -xzf gurobi10.0.0_armlinux64.tar.gz; \
        rm gurobi10.0.0_armlinux64.tar.gz; \
        ln -sfn /opt/gurobi1000/armlinux64 /opt/gurobi; \
    else \
        wget -q https://packages.gurobi.com/10.0/gurobi10.0.0_linux64.tar.gz; \
        tar -xzf gurobi10.0.0_linux64.tar.gz; \
        rm gurobi10.0.0_linux64.tar.gz; \
        ln -sfn /opt/gurobi1000/linux64 /opt/gurobi; \
    fi

ENV GUROBI_HOME=/opt/gurobi
ENV PATH="/opt/gurobi/bin:${PATH}"
ENV LD_LIBRARY_PATH="/opt/gurobi/lib"

# Installing Soplex (for SCIP)
RUN wget https://github.com/scipopt/soplex/archive/refs/tags/release-716.tar.gz \
    && tar -xf release-716.tar.gz \
    && rm release-716.tar.gz \
    && cd soplex-release-716 \
    && mkdir build \
    && cd build \
    && cmake .. \
    && make

ENV SOPLEX_HOME="/opt/soplex-release-716/build"

# Installing HiGHS
# Under emulation (BUILDPLATFORM != TARGETPLATFORM, e.g. amd64 on Apple Silicon), gcc's parallel LTO link fails
# ("write jobserver: Bad file descriptor"), so LTO is turned off there. Native builds are unchanged.
ARG BUILDPLATFORM
ARG TARGETPLATFORM
RUN wget https://github.com/ERGO-Code/HiGHS/releases/download/v1.16.1/source-archive.tar.gz \
    && tar -xf source-archive.tar.gz \
    && rm source-archive.tar.gz \
    && cd HiGHS \
    && LTO="" \
    && if [ "$BUILDPLATFORM" != "$TARGETPLATFORM" ]; then LTO="-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF"; fi \
    && cmake -B build -S . $LTO \
    && cmake --build build -- -j${JOBS}

ENV PATH="/opt/HiGHS/build/bin:${PATH}"

# Installing TinyCThread for TPI support
RUN git clone --depth 1 https://github.com/tinycthread/tinycthread.git \
    && cd tinycthread \
    && mkdir build \
    && cd build \
    && cmake .. -DCMAKE_PREFIX_PATH=/usr/local \
    && make -j${JOBS} \
    && cp libtinycthread.a /usr/local/lib/ \
    && cp ../source/tinycthread.h /usr/local/include/ \
    && ldconfig

# Installing SCIP with TPI support for parallel solving using TinyCThread
RUN wget https://github.com/scipopt/scip/archive/refs/tags/v924.tar.gz \
    && tar -xf v924.tar.gz \
    && rm v924.tar.gz \
    && cd scip-924 \
    && mkdir build \
    && cd build \
    && cmake .. -DAUTOBUILD=on -DSOPLEX_DIR=${SOPLEX_HOME} -DTPI=tny -DCMAKE_PREFIX_PATH=/usr/local \
    && make -j${JOBS}

ENV PATH="${PATH}:/opt/scip-924/build/bin"
ENV LD_LIBRARY_PATH="/opt/scip-924/build/lib:/usr/local/lib:${LD_LIBRARY_PATH}"

# Installing SageMath tools
RUN sage -pip install bitstring==4.0.1 \
    gurobipy==11.0 \
    joblib==1.4.2 \
    kaleido==1.0.0 \
    keras==2.13.1 \
    minizinc==0.5.0 \
    networkx==2.8.8 \
    numpy==1.24.3 \
    pandas==1.5.2 \
    plotly==6.2.0 \
    prettytable==3.6.0 \
    progress==1.6 \
    psutil==7.1.3 \
    pycosat==0.6.3 \
    pygments==2.12.0 \
    pytest-benchmark==4.0.0 \
    pytest-cov==4.0.0 \
    pytest-isolate==0.0.14 \
    pytest-xdist==3.6.1 \
    pytest==7.2.1 \
    ruff==0.15.2 \
    sage-package==0.0.7 \
    setuptools==59.6.0 \
    sphinx==5.0.0 \
    sphinxcontrib-bibtex==2.5.0 \
    tensorflow==2.13.0

# Installing nist sts
RUN curl -O -s https://csrc.nist.gov/CSRC/media/Projects/Random-Bit-Generation/documents/sts-2_1_2.zip \
    && unzip sts-2_1_2.zip
COPY required_dependencies/assess.c /opt/sts-2.1.2/sts-2.1.2/src/
COPY required_dependencies/utilities.c /opt/sts-2.1.2/sts-2.1.2/src/
COPY required_dependencies/utilities.h /opt/sts-2.1.2/sts-2.1.2/include/
RUN cd /opt/sts-2.1.2/sts-2.1.2 \
    && make \
    && mv /opt/sts-2.1.2/sts-2.1.2 /usr/local/bin/ \
    && ln -s /usr/local/bin/sts-2.1.2/assess /usr/local/bin/niststs \
    && rm /opt/sts-2_1_2.zip


# Installing Minizinc
# No official Linux arm64 bundle exists, so on arm64 we build from source (still 2.9.4)
# and install under /MiniZinc to keep all downstream path references identical.
RUN if [ "$TARGETARCH" = "arm64" ]; then \
        wget https://github.com/MiniZinc/libminizinc/archive/refs/tags/2.9.4.tar.gz \
        && tar -xf 2.9.4.tar.gz \
        && rm 2.9.4.tar.gz \
        && cmake -B libminizinc-2.9.4/build -S libminizinc-2.9.4 -DCMAKE_INSTALL_PREFIX=/MiniZinc \
        && cmake --build libminizinc-2.9.4/build -j${JOBS} \
        && cmake --install libminizinc-2.9.4/build \
        && rm -rf libminizinc-2.9.4; \
    else \
        wget https://github.com/MiniZinc/MiniZincIDE/releases/download/2.11.1/MiniZincIDE-2.11.1-x86_64-linux-gnu.tgz \
        && tar -xf MiniZincIDE-2.11.1-x86_64-linux-gnu.tgz \
        && mv MiniZincIDE-2.11.1-x86_64-linux-gnu /MiniZinc \
        && rm MiniZincIDE-2.11.1-x86_64-linux-gnu.tgz; \
    fi

# Copy all MiniZinc components to system locations
RUN cp /MiniZinc/bin/* /usr/local/bin/
RUN mkdir -p /usr/local/share/minizinc && cp -r /MiniZinc/share/minizinc/* /usr/local/share/minizinc/

RUN printf '%s\n' \
  '#!/bin/sh' \
  'export LD_LIBRARY_PATH=/MiniZinc/lib:"$LD_LIBRARY_PATH"' \
  'export SCIPOPTDIR=/opt/scip-924/build' \
  'export PATH="$SCIPOPTDIR/bin:$PATH"' \
  'export LD_LIBRARY_PATH="$SCIPOPTDIR/lib:$LD_LIBRARY_PATH"' \
  'exec /MiniZinc/bin/minizinc "$@"' \
  > /usr/local/bin/minizinc-wrapper \
  && chmod +x /usr/local/bin/minizinc-wrapper \
  && ln -sf /usr/local/bin/minizinc-wrapper /usr/local/bin/minizinc

# Installing Chuffed
RUN wget https://github.com/chuffed/chuffed/archive/refs/tags/0.13.2.tar.gz \
    && tar -xf 0.13.2.tar.gz \
    && rm 0.13.2.tar.gz

RUN cd chuffed-0.13.2 \
    && cmake -B build -S . \
    && cmake --build build \
    && cmake --build build --target install

# Installing Choco
RUN wget https://github.com/chocoteam/choco-solver/archive/refs/tags/v4.10.18.tar.gz \
    && tar -xf v4.10.18.tar.gz \
    && rm v4.10.18.tar.gz

RUN mv choco-solver-4.10.18/parsers/src/main/minizinc/fzn-choco* /usr/local/bin \
    && mkdir /usr/local/share/minizinc/choco \
    && mv choco-solver-4.10.18/parsers/src/main/minizinc/mzn_lib/* /usr/local/share/minizinc/choco

RUN wget https://github.com/chocoteam/choco-solver/releases/download/v4.10.18/choco-solver-4.10.18-light.jar

# Update files
RUN sed -i 's&JAR_FILE=.*&JAR_FILE="/opt/choco-solver-4.10.18-light.jar"&g' /usr/local/bin/fzn-choco.py

RUN echo '\
{\n\
  "name": "Choco-solver",\n\
  "version": "4.10.18",\n\
  "id": "org.choco.choco",\n\
  "executable": "/usr/local/bin/fzn-choco.sh",\n\
  "mznlib": "/usr/local/share/minizinc/choco",\n\
  "tags": ["cp","int"],\n\
  "stdFlags": ["-a","-n","-s","-p","-r","-f","-t","--cp-profiler"]\n\
}\
' > /usr/local/share/minizinc/solvers/choco.msc

# Installing OR-Tools (CP-SAT backend for MiniZinc)
# Google ships one release tarball per platform; each already bundles a
# MiniZinc solver descriptor, but under an id/tags that don't match the
# "cp-sat" name claasp uses everywhere (see cipher_modules/models/cp/solvers.py),
# so we register our own descriptor pointing at the extracted files instead.
ARG ORTOOLS_VERSION=9.9.3963
RUN set -eux; \
    cd /opt; \
    if [ "$TARGETARCH" = "arm64" ]; then \
        wget -q "https://github.com/google/or-tools/releases/download/v9.9/or-tools_arm64_debian-11_cpp_v${ORTOOLS_VERSION}.tar.gz" -O or-tools.tar.gz; \
        tar -xzf or-tools.tar.gz; \
        rm or-tools.tar.gz; \
        mv "or-tools_aarch64_Debian-11_cpp_v${ORTOOLS_VERSION}" or-tools; \
    else \
        wget -q "https://github.com/google/or-tools/releases/download/v9.9/or-tools_amd64_ubuntu-22.04_cpp_v${ORTOOLS_VERSION}.tar.gz" -O or-tools.tar.gz; \
        tar -xzf or-tools.tar.gz; \
        rm or-tools.tar.gz; \
        mv "or-tools_x86_64_Ubuntu-22.04_cpp_v${ORTOOLS_VERSION}" or-tools; \
    fi; \
    cp /opt/or-tools/bin/fzn-cp-sat /usr/local/bin/; \
    chmod +x /usr/local/bin/fzn-cp-sat; \
    mkdir -p /usr/local/lib/or-tools; \
    cp /opt/or-tools/lib/*.so* /usr/local/lib/or-tools/; \
    echo "/usr/local/lib/or-tools" > /etc/ld.so.conf.d/or-tools.conf; \
    ldconfig; \
    mkdir -p /usr/local/share/minizinc/cpsat; \
    cp -r /opt/or-tools/share/minizinc/cpsat/* /usr/local/share/minizinc/cpsat/; \
    rm -rf /opt/or-tools

RUN mkdir -p /usr/local/share/minizinc/solvers \
  && printf '%s\n' \
  '{' \
  '  "name": "OR-Tools CP-SAT",' \
  "  \"version\": \"${ORTOOLS_VERSION}\"," \
  '  "id": "cp-sat",' \
  '  "executable": "/usr/local/bin/fzn-cp-sat",' \
  '  "mznlib": "/usr/local/share/minizinc/cpsat",' \
  '  "tags": ["cp-sat", "ortools", "cp", "int", "lcg"],' \
  '  "stdFlags": ["-a", "-f", "-p", "-r", "-s", "-v"],' \
  '  "supportsMzn": false,' \
  '  "supportsFzn": true,' \
  '  "needsSolns2Out": true,' \
  '  "needsMznExecutable": false,' \
  '  "needsStdlibDir": false,' \
  '  "isGUIApplication": false' \
  '}' > /usr/local/share/minizinc/solvers/cp-sat.msc

# Installing CryptoMiniSat
RUN wget https://github.com/msoos/cryptominisat/archive/refs/tags/release/v5.19.0.tar.gz \
    && tar -xf v5.19.0.tar.gz \
    && rm v5.19.0.tar.gz \
    && cd cryptominisat-release-v5.19.0 \
    && cmake -DENABLE_TESTING=OFF -DIPASIR=ON -B build -S . \
    && cmake --build build

ENV PATH="/opt/cryptominisat-release-v5.19.0/build/:${PATH}"

# Installing pycryptosat (the CryptoMiniSat Python module, used by claasp and by the Sage SAT interface) with the
# same version, instead of 5.8.0 of the python3-cryptominisat package
RUN sage -pip install pycryptosat==5.19.0

# Installing Kissat
RUN wget https://github.com/arminbiere/kissat/archive/refs/tags/rel-4.0.5.tar.gz \
    && tar -xf rel-4.0.5.tar.gz \
    && rm rel-4.0.5.tar.gz \
    && cd kissat-rel-4.0.5/ \
    && ./configure \
    && cd build/ \
    && make

ENV PATH="/opt/kissat-rel-4.0.5/build/:${PATH}"

# Installing Parkissat
RUN wget -O parkissat.tar.gz https://github.com/songfu1983/ParKissat-RS/archive/refs/heads/master.tar.gz \
    && ls / \
    && tar -xf parkissat.tar.gz \
    && rm parkissat.tar.gz

RUN cd ./ParKissat-RS-master/ \
    && make

ENV PATH="/opt/ParKissat-RS-master/:${PATH}"

# Installing Glucose
RUN git clone https://github.com/audemard/glucose.git glucose-syrup \
    && cd glucose-syrup \
    && git checkout 674dbba75b47864a332ba797bec80dcaca0a4857

RUN cd glucose-syrup/simp \
    && make

RUN cd glucose-syrup/parallel \
    && make

ENV PATH="/opt/glucose-syrup/simp:/opt/glucose-syrup/parallel:${PATH}"

# Installing MathSat (x86_64 only — no Linux arm64 binary available from the vendor)
RUN if [ "$TARGETARCH" != "arm64" ]; then \
        wget https://mathsat.fbk.eu/release/mathsat-5.6.11-linux-x86_64.tar.gz \
        && tar -xf mathsat-5.6.11-linux-x86_64.tar.gz \
        && rm mathsat-5.6.11-linux-x86_64.tar.gz \
        && ln -sf /opt/mathsat-5.6.11-linux-x86_64/bin/* /usr/local/bin/; \
    fi

# Installing Minisat
RUN wget https://github.com/stp/minisat/archive/refs/tags/releases/2.2.1.zip \
    && unzip 2.2.1.zip  \
    && rm 2.2.1.zip

RUN cd minisat-releases-2.2.1/  \
    && mkdir build && cd build \
    && cmake .. \
    && make

ENV PATH="/opt/minisat-releases-2.2.1/build:${PATH}"

# Installing Espresso
RUN wget https://github.com/classabbyamp/espresso-logic/archive/refs/tags/1.1.tar.gz \
    && tar -xf 1.1.tar.gz \
    && rm 1.1.tar.gz

RUN cd espresso-logic-1.1 \
    && cd espresso-src \
    && make

ENV PATH="/opt/espresso-logic-1.1/bin:${PATH}"

# Installing Cadical
RUN wget https://github.com/arminbiere/cadical/archive/refs/tags/rel-3.1.1.tar.gz \
    && tar -xf rel-3.1.1.tar.gz \
    && rm rel-3.1.1.tar.gz

RUN cd cadical-rel-3.1.1 \
    && ./configure \
    && make

ENV PATH="/opt/cadical-rel-3.1.1/build:${PATH}"

# Installing Yices
# The build output directory name is derived from the host triple (e.g.
# x86_64-pc-linux-gnu-release or aarch64-unknown-linux-gnu-release), so we
# symlink the built binaries into /usr/local/bin instead of hard-coding it.
RUN wget https://github.com/SRI-CSL/yices2/archive/refs/tags/yices-2.7.0.tar.gz \
    && tar -xf yices-2.7.0.tar.gz \
    && rm yices-2.7.0.tar.gz \
    && cd yices2-yices-2.7.0 \
    && autoconf \
    && ./configure --enable-thread-safety \
    && make -j${JOBS} \
    && ln -sf /opt/yices2-yices-2.7.0/build/*/dist/bin/* /usr/local/bin/

COPY required_dependencies/sage_numerical_backends_gurobi-9.3.1.tar.gz /opt/
RUN cd /opt/ && sage -pip install sage_numerical_backends_gurobi-9.3.1.tar.gz

RUN apt-get install -y coinor-cbc coinor-libcbc-dev
RUN sage -python -m pip install sage-numerical-backends-coin==9.0b12

# Installing Mallob (SAT engine only: SMT, MaxSAT and Satsuma are disabled).
# SATWITHPRE must stay enabled, otherwise the minimal build does not compile.
# Building with an absolute build directory lets Mallob find its sub-process
# executables from any working directory. The first sed (Mallob bug, may be
# reported upstream) widens the per-thread clause producer bit (an int "1 << id")
# so that thread ids >= 31 are handled correctly.
# Mallob fetches YalSAT with a bare "curl -L" (no retry, no checksum) and skips
# the fetch when the sources are already in lib/yalsat, so YalSAT 03v is fetched
# here with bounded retries, verified against a pinned SHA-256 and extracted.
# The second sed (Mallob bug, may be reported upstream) fixes the solver
# configurations shipped by Mallob: in config/sat/base/satisfiable.json some
# integer settings are written as strings (e.g. "eliminate": "0" for Kissat,
# "inprocessing": "0" for CaDiCaL). Mallob stores them as strings, but the
# Kissat and CaDiCaL backends read "set" values as integers, so the solver
# threads receiving them crash with std::bad_variant_access. Mallob still exits
# 0 and reports a result, so the crash is easy to miss. The sed unquotes values
# made only of digits; strings such as "sat" are left untouched. The grep after
# it is a guard: it fails the build if any numeric value is still quoted (e.g. a
# float such as "0.5" added by a newer Mallob version), instead of silently
# shipping configurations that crash solver threads.
RUN apt-get -q update \
    && apt-get install --no-install-recommends -y libopenmpi-dev openmpi-bin gdb

RUN wget -O /opt/mallob.tar.gz https://github.com/domschrei/mallob/archive/aa168a74d80911b5f81b75467f77b699e451cb73.tar.gz \
    && tar -xf /opt/mallob.tar.gz -C /opt \
    && rm /opt/mallob.tar.gz \
    && mv /opt/mallob-aa168a74d80911b5f81b75467f77b699e451cb73 /opt/mallob \
    && cd /opt/mallob \
    && sed -i 's/1 << \(c\.producerId\|localId\)/(cls_producers_bitset) 1 << \1/' \
        src/app/sat/sharing/filter/produced_clause_filter_commons.hpp \
        src/app/sat/sharing/filter/exact_clause_filter.hpp src/app/sat/sharing/filter/importing_solver.hpp \
    && sed -i -E 's/"value": "(-?[0-9]+)"/"value": \1/' config/sat/base/*.json \
    && ! grep -qE '"value": "-?[0-9.]+"' config/sat/base/*.json \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 10 --retry-max-time 600 \
        --connect-timeout 30 --max-time 300 \
        -o lib/yalsat/yalsat.zip https://fmv.jku.at/yalsat/yalsat-03v.zip \
    && echo "596ad9eb729ddfd67c2256adb20ff8d4d9d7018004d838f6b4e449b8b5be426a  lib/yalsat/yalsat.zip" \
        | sha256sum -c - \
    && unzip -q lib/yalsat/yalsat.zip -d lib/yalsat \
    && mv lib/yalsat/yalsat-03v/* lib/yalsat/ \
    && rmdir lib/yalsat/yalsat-03v \
    && rm lib/yalsat/yalsat.zip \
    && MALLOB_MINIMAL=1 bash scripts/setup/cmake-make.sh /opt/mallob/build \
        -DMALLOB_APP_SATWITHPRE=1 -DMALLOB_USE_SATSUMA=0 -DMALLOB_USE_JEMALLOC=1 \
        -DMALLOB_USE_CADICAL=1 -DMALLOB_USE_KISSAT=1 -DMALLOB_USE_LINGELING=1 \
        -DMALLOB_MAX_N_APPTHREADS_PER_PROCESS=128

# Mallob resolves its configuration files relative to the working directory,
# so the "mallob" wrapper passes them as absolute paths (later options override
# earlier ones, so user-supplied options still win).
RUN printf '%s\n' \
    '#!/bin/sh' \
    'export RDMAV_FORK_SAFE=1' \
    'exec /opt/mallob/build/mallob -sat-config-dirs=/opt/mallob/config/sat/base -preprocess-config=/opt/mallob/config/satwithpre/actors_default.json "$@"' \
    > /usr/local/bin/mallob \
    && chmod +x /usr/local/bin/mallob


# Modular boomerang probabilities require a float-capable solver. Use matching
# Gecode binaries and MiniZinc definitions when the image has none installed.
COPY docker/install_gecode.sh /usr/local/bin/install-gecode
RUN bash /usr/local/bin/install-gecode

# Installing z3 5.5.0 (the default SMT solver) on amd64 in /usr/local/bin, before the z3 4.8.12 package in the PATH.
# z3 5 needs CMake 3.26 to build, newer than the one of Ubuntu 22.04, so the executable comes from the official
# z3-solver wheel. arm64 keeps the package: the arm64 wheel needs glibc 2.38, newer than the one of Ubuntu 22.04.
RUN if [ "$TARGETARCH" != "arm64" ]; then \
        sage -pip install z3-solver==5.5.0.0 \
        && z3 --version | grep -q "5.5.0"; \
    fi


FROM claasp-base AS claasp-lib

# Create a non-root user "sage" with home directory
ARG NAME=sage
RUN adduser --uid 1000 ${NAME} \
    && echo "sage ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers

RUN chown -R ${NAME}:${NAME} /usr/local/bin/sts-2.1.2

USER sage

WORKDIR /home/${NAME}/tii-claasp
COPY . .
RUN make install

ENV TERM=xterm-color
