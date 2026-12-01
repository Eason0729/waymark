#!/usr/bin/env bash
# Install the programs `devkit start` runs into <programs-dir>:
#   t3-code/      patched T3 Code, built from pinned source with its own Node
#   code-server/  pinned code-server release
# Work files stay under <work-dir>. Requires git, curl, sha256sum and Volta.
set -euo pipefail

T3_CODE_REPOSITORY=https://github.com/pingdotgg/t3code
T3_CODE_COMMIT=bc0f04da94f64b5e487c598761a43b4cf06b2ac9 # v0.1.13
T3_CODE_NODE=26.13.1
T3_CODE_PNPM=12.14.0

CODE_SERVER_VERSION=4.145.2
declare -A CODE_SERVER_SHA256=(
    [amd64]=2f6db6c3e8b733dd6b3aeee83532e148b2bae2e392353ba85452d03572348962
    [arm64]=e867a34416e2da4a83496b09580001893e7a4e5bb58a0624c4fcd22819e7d53d
)

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <programs-dir> <work-dir>" >&2
    exit 2
fi
programs=$(realpath -m "$1")
work=$(realpath -m "$2")
patches=$(dirname "$(realpath "$0")")/t3-code
mkdir -p "$programs" "$work"

# Replace $programs/$1 with the staged directory $2 in one rename.
swap_in() {
    local name=$1 staged=$2
    rm -rf "$programs/.$name.old"
    if [[ -e $programs/$name ]]; then
        mv "$programs/$name" "$programs/.$name.old"
    fi
    mv "$staged" "$programs/$name"
    rm -rf "$programs/.$name.old"
}

install_t3_code() {
    local version
    version="$T3_CODE_COMMIT node-$T3_CODE_NODE $(cat "$patches"/*.patch | sha256sum | cut -d' ' -f1)"
    if [[ -f $programs/t3-code/.version && $(<"$programs/t3-code/.version") == "$version" ]]; then
        echo "t3-code is up to date"
        return
    fi
    local source=$work/t3-code-src staged=$programs/.t3-code.new
    rm -rf "$source" "$staged"
    git init --quiet "$source"
    git -C "$source" fetch --quiet --depth 1 "$T3_CODE_REPOSITORY" "$T3_CODE_COMMIT"
    git -C "$source" checkout --quiet FETCH_HEAD
    git -C "$source" apply "$patches"/*.patch

    local run=(volta run --node "$T3_CODE_NODE" --pnpm "$T3_CODE_PNPM")
    (
        cd "$source"
        export CI=1
        "${run[@]}" pnpm install --frozen-lockfile \
            --filter 't3...' --filter '@t3tools/web...' --filter '@t3tools/scripts...'
        "${run[@]}" pnpm exec vp run --filter t3 build
        "${run[@]}" pnpm --filter t3 deploy --prod "$staged"
    )
    # node-pty is compiled for this Node; the server must run on the same one.
    cp "$("${run[@]}" node -p process.execPath)" "$staged/node"
    cp "$source/LICENSE" "$staged/LICENSE"
    echo "$version" >"$staged/.version"
    swap_in t3-code "$staged"
    echo "installed t3-code $T3_CODE_COMMIT"
}

install_code_server() {
    local arch
    case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *)
        echo "code-server: unsupported architecture $(uname -m)" >&2
        return 1
        ;;
    esac
    local name=code-server-$CODE_SERVER_VERSION-linux-$arch
    if [[ -f $programs/code-server/.version && $(<"$programs/code-server/.version") == "$name" ]]; then
        echo "code-server is up to date"
        return
    fi
    local archive=$work/$name.tar.gz staged=$programs/.code-server.new
    if ! echo "${CODE_SERVER_SHA256[$arch]}  $archive" | sha256sum --check --status 2>/dev/null; then
        curl --fail --location --silent --show-error --output "$archive" \
            "https://github.com/coder/code-server/releases/download/v$CODE_SERVER_VERSION/$name.tar.gz"
        echo "${CODE_SERVER_SHA256[$arch]}  $archive" | sha256sum --check --quiet
    fi
    rm -rf "$staged"
    mkdir -p "$staged"
    tar --extract --gzip --file "$archive" --directory "$staged" --strip-components 1
    echo "$name" >"$staged/.version"
    swap_in code-server "$staged"
    echo "installed $name"
}

install_t3_code
install_code_server
