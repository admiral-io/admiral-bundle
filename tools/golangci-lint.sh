#!/usr/bin/env bash
set -euo pipefail

# Runs golangci-lint GOLANGCI_LINT_VERSION, built by the Go this module selects
# (go.mod's toolchain line included) and kept in this repository's build/bin
# under a name carrying both versions. A binary built with an older Go panics
# with "file requires newer Go version", and one shared binary in GOPATH/bin
# gets rebuilt every time a session moves between repositories on different
# Go patch releases. Keep GOLANGCI_LINT_VERSION in lockstep with
# .github/workflows/ci.yaml.
#
# golangci-lint refuses to start while another run holds its lock in the temp
# directory, shared by every repository, so `run` waits for the lock instead.

GOLANGCI_LINT_VERSION="v2.15.0"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
go_version="$(go env GOVERSION)"
bin_dir="${root}/build/bin"
bin="${bin_dir}/golangci-lint-${GOLANGCI_LINT_VERSION}-${go_version}"

if [[ ! -x "${bin}" ]]; then
    echo "Installing golangci-lint ${GOLANGCI_LINT_VERSION} with ${go_version} into build/bin..." >&2
    tmp="$(mktemp -d)"
    trap 'rm -rf "${tmp}"' EXIT
    GOBIN="${tmp}" GOTOOLCHAIN="${go_version}" go install \
        "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION}"
    mkdir -p "${bin_dir}"
    rm -f "${bin_dir}"/golangci-lint-v*
    mv "${tmp}/golangci-lint" "${bin}"
    rm -rf "${tmp}"
    trap - EXIT
fi

if [[ "${1:-}" == run ]]; then
    shift
    set -- run --allow-serial-runners "$@"
fi

exec "${bin}" "$@"
