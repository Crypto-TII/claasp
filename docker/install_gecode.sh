#!/usr/bin/env bash
# Install a compatible Gecode executable and MiniZinc library on Linux.
# Run as root in the CLAASP image (or with sudo). Existing working installs
# are preserved. Requires curl, CMake (3.21 or newer), a C++ compiler and MPFR/GMP headers.
set -euo pipefail

smoke_model='include "globals.mzn"; array[1..3] of int: values=[1,3,7]; var 1..3: i; var 0.0..1.0: p; constraint p=int2float(values[i])/7.0; solve satisfy;'

smoke_test() {
    printf '%s\n' "$smoke_model" | minizinc --solver gecode --time-limit 5000 --input-from-stdin >/dev/null 2>&1 || return 1
    # claasp runs MiniZinc through the minizinc Python package, which can pick another Gecode configuration
    # than the command line (the first one listed instead of the newest), so that path is checked too.
    if python3 -c 'import minizinc' >/dev/null 2>&1; then
        SMOKE_MODEL="$smoke_model" python3 -c 'import os, minizinc; model = minizinc.Model(); model.add_string(os.environ["SMOKE_MODEL"]); assert minizinc.Instance(minizinc.Solver.lookup("gecode"), model).solve().status.has_solution()' >/dev/null 2>&1 || return 1
    fi
}

# Check one Gecode solver configuration file
gecode_config_works() {
    printf '%s\n' "$smoke_model" | minizinc --solver "$1" --time-limit 5000 --input-from-stdin >/dev/null 2>&1
}

if smoke_test; then
    exit 0
fi
if [[ $(id -u) != 0 ]]; then
    echo 'Run this installer as root (or with sudo).' >&2
    exit 1
fi

gecode_prefix=/opt/gecode-6.6.3
if [[ ! -x "$gecode_prefix/bin/fzn-gecode" ]]; then
    gecode_build_dir=$(mktemp -d)
    trap 'rm -rf "$gecode_build_dir"' EXIT
    curl -fsSL --retry 3 \
        https://github.com/Gecode/gecode/archive/refs/tags/release-6.6.3.tar.gz \
        -o "$gecode_build_dir/gecode.tar.gz"
    echo "41a6ef8a258c6c638d9aad45e18a87b4dad7492dc89318e68edbd40747aadb16  $gecode_build_dir/gecode.tar.gz" | sha256sum -c -
    tar -xzf "$gecode_build_dir/gecode.tar.gz" -C "$gecode_build_dir"
    # Since 6.4.0 Gecode is built with CMake (its configure script now requires uv).
    gecode_source_dir="$gecode_build_dir/gecode-release-6.6.3"
    cmake -S "$gecode_source_dir" -B "$gecode_source_dir/build" -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$gecode_prefix" -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_TESTING=OFF \
        -DGECODE_ENABLE_GIST=OFF -DGECODE_ENABLE_QT=OFF -DGECODE_ENABLE_EXAMPLES=OFF
    cmake --build "$gecode_source_dir/build" -j"${GECODE_BUILD_JOBS:-4}"
    cmake --install "$gecode_source_dir/build"
fi

printf '%s\n' "$gecode_prefix/lib" > /etc/ld.so.conf.d/claasp-gecode-6.6.3.conf
ldconfig

minizinc_stdlib_dir=$(minizinc --config-dirs | python3 -c 'import json,sys; print(json.load(sys.stdin)["mznStdlibDir"])')
mkdir -p "$minizinc_stdlib_dir/solvers"
gecode_config=$(cat <<EOF
{
  "id": "org.gecode.gecode",
  "name": "Gecode",
  "description": "Gecode FlatZinc executable",
  "version": "6.6.3",
  "mznlib": "$gecode_prefix/share/minizinc/gecode",
  "executable": "$gecode_prefix/bin/fzn-gecode",
  "tags": ["cp", "int", "float", "set", "restart"],
  "stdFlags": ["-a", "-f", "-n", "-p", "-r", "-s", "-t"],
  "supportsMzn": false,
  "supportsFzn": true,
  "needsSolns2Out": true,
  "needsMznExecutable": false,
  "needsStdlibDir": false,
  "isGUIApplication": false
}
EOF
)
printf '%s\n' "$gecode_config" > "$minizinc_stdlib_dir/solvers/gecode.msc"
# MiniZinc also reads the solver configurations in /usr/local/share and /usr/share. A gecode.msc there (e.g. a
# copy of the one in the MiniZinc bundle, whose Gecode cannot run here) is listed before the one above, and the
# minizinc Python package (minizinc.Solver.lookup) takes the first one listed, so it is replaced as well, but only
# if its Gecode cannot run: a working configuration is left as it is.
for solver_dir in /usr/local/share/minizinc/solvers /usr/share/minizinc/solvers; do
    if [[ -f "$solver_dir/gecode.msc" ]] && ! gecode_config_works "$solver_dir/gecode.msc"; then
        printf '%s\n' "$gecode_config" > "$solver_dir/gecode.msc"
    fi
done
smoke_test
