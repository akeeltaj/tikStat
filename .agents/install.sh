#!/usr/bin/env bash
set -euo pipefail

GOLANGCI_LINT_VERSION="2.16.0"
STATICCHECK_VERSION="2026.2.2"
PROMETHEUS_VERSION="3.17.0"

if ! command -v go >/dev/null 2>&1; then
  echo "error: go toolchain is required but not found on PATH" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *)
    echo "error: unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

GOBIN_DIR="$(go env GOPATH)/bin"
mkdir -p "$GOBIN_DIR"
export PATH="${GOBIN_DIR}:/usr/local/go/bin:${PATH}"

# Ensure Go binaries remain on PATH in non-interactive bash shells
if [ -f "${HOME}/.bashrc" ]; then
  sed -i '/case \$- in/,/esac/d' "${HOME}/.bashrc" 2>/dev/null || true
else
  touch "${HOME}/.bashrc"
fi
PATH_EXPORT="export PATH=\"${GOBIN_DIR}:/usr/local/go/bin:\$PATH\""
grep -qxF "$PATH_EXPORT" "${HOME}/.bashrc" || echo "$PATH_EXPORT" >> "${HOME}/.bashrc"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

if ! golangci-lint --version 2>/dev/null | grep -q "version ${GOLANGCI_LINT_VERSION}"; then
  echo "Installing golangci-lint v${GOLANGCI_LINT_VERSION}..."
  curl -fsSL "https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}/golangci-lint-${GOLANGCI_LINT_VERSION}-linux-${GOARCH}.tar.gz" \
    -o "${TMPDIR}/golangci-lint.tar.gz"
  tar -xzf "${TMPDIR}/golangci-lint.tar.gz" -C "${TMPDIR}"
  install -m 0755 "${TMPDIR}/golangci-lint-${GOLANGCI_LINT_VERSION}-linux-${GOARCH}/golangci-lint" "${GOBIN_DIR}/golangci-lint"
fi

if ! staticcheck -version 2>/dev/null | grep -q "${STATICCHECK_VERSION}"; then
  echo "Installing staticcheck ${STATICCHECK_VERSION}..."
  curl -fsSL "https://github.com/dominikh/go-tools/releases/download/${STATICCHECK_VERSION}/staticcheck_linux_${GOARCH}.tar.gz" \
    -o "${TMPDIR}/staticcheck.tar.gz"
  tar -xzf "${TMPDIR}/staticcheck.tar.gz" -C "${TMPDIR}"
  install -m 0755 "${TMPDIR}/staticcheck/staticcheck" "${GOBIN_DIR}/staticcheck"
fi

if ! promtool --version 2>/dev/null | grep -q "version ${PROMETHEUS_VERSION}"; then
  echo "Installing promtool v${PROMETHEUS_VERSION}..."
  curl -fsSL "https://github.com/prometheus/prometheus/releases/download/v${PROMETHEUS_VERSION}/prometheus-${PROMETHEUS_VERSION}.linux-${GOARCH}.tar.gz" \
    -o "${TMPDIR}/prometheus.tar.gz"
  tar -xzf "${TMPDIR}/prometheus.tar.gz" -C "${TMPDIR}" "prometheus-${PROMETHEUS_VERSION}.linux-${GOARCH}/promtool"
  install -m 0755 "${TMPDIR}/prometheus-${PROMETHEUS_VERSION}.linux-${GOARCH}/promtool" "${GOBIN_DIR}/promtool"
fi

if [ -f "go.mod" ]; then
  echo "Downloading Go modules..."
  go mod download
fi

echo "Environment ready:"
go version
golangci-lint --version
staticcheck -version
promtool --version | head -n 1
