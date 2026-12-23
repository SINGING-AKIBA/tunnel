#!/usr/bin/env bash
set -euo pipefail

version="${VERSION:-dev}"
out_dir="${OUT_DIR:-dist}"
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stage_dir="$(mktemp -d)"
WINTUN_VERSION="0.14.1"
WINTUN_SHA256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
WINTUN_URL="https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip"
trap 'rm -rf "${stage_dir}"' EXIT

mkdir -p "${root_dir}/${out_dir}"
rm -f "${root_dir}/${out_dir}"/tunnel-*.tar.gz "${root_dir}/${out_dir}"/tunnel-*.zip "${root_dir}/${out_dir}"/SHA256SUMS

build_target() {
  local goos="$1"
  local goarch="$2"
  local suffix="$3"
  local package_dir="${stage_dir}/tunnel-${suffix}"
  mkdir -p "${package_dir}"
  local exe_suffix=""
  if [[ "${goos}" == "windows" ]]; then
    exe_suffix=".exe"
  fi
  local client_ldflags="-s -w"
  if [[ "${goos}" == "windows" ]]; then
    client_ldflags="-s -w -H=windowsgui -X main.defaultDesktop=true"
  fi
  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
    go build -trimpath -ldflags "${client_ldflags}" \
    -o "${package_dir}/tunnel-client${exe_suffix}" "${root_dir}/cmd/tunnel-client"
  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
    go build -trimpath -ldflags "-s -w" \
    -o "${package_dir}/tunnel-server${exe_suffix}" "${root_dir}/cmd/tunnel-server"
  cp "${root_dir}/deploy/native-wireguard/${goos}.md" "${package_dir}/NATIVE-WIREGUARD.md"
  cp "${root_dir}/docs/user-guide/getting-started.md" "${package_dir}/使用说明.txt"
  if [[ "${goos}" == "linux" ]]; then
    cp "${root_dir}/deploy/install-client-linux.sh" "${package_dir}/install-client-linux.sh"
    cp "${root_dir}/deploy/tunnel-client.service" "${package_dir}/tunnel-client.service"
  fi
  printf '%s\n' "${version}" > "${package_dir}/VERSION"
  if [[ "${goos}" == "darwin" ]]; then
    cp "${root_dir}/deploy/run-client-macos.command" "${package_dir}/run-client-macos.command"
    cp "${root_dir}/deploy/stop-client-macos.command" "${package_dir}/stop-client-macos.command"
    chmod 0755 "${package_dir}/run-client-macos.command" "${package_dir}/stop-client-macos.command"
  fi
  if [[ "${goos}" == "windows" ]]; then
    local wintun_archive="${stage_dir}/wintun-${WINTUN_VERSION}.zip"
    if [[ ! -f "${wintun_archive}" ]]; then
      curl -fsSL --retry 3 --retry-delay 2 "${WINTUN_URL}" -o "${wintun_archive}"
      echo "${WINTUN_SHA256}  ${wintun_archive}" | sha256sum --check -
      unzip -q "${wintun_archive}" -d "${stage_dir}/wintun"
    fi
    cp "${stage_dir}/wintun/wintun/bin/amd64/wintun.dll" "${package_dir}/wintun.dll"
    test -s "${package_dir}/wintun.dll"
    cp "${root_dir}/deploy/run-client-as-admin.ps1" "${package_dir}/run-client-as-admin.ps1"
    cp "${root_dir}/deploy/run-client-as-admin.cmd" "${package_dir}/run-client-as-admin.cmd"
    cp "${stage_dir}/wintun/wintun/LICENSE.txt" "${package_dir}/WINTUN-COPYING"
    test -s "${package_dir}/WINTUN-COPYING"
    cat > "${package_dir}/WINTUN-NOTICE.txt" <<EOF
Wintun ${WINTUN_VERSION}
Upstream: https://www.wintun.net/
Source: https://git.zx2c4.com/wintun/
Archive SHA-256: ${WINTUN_SHA256}
Prebuilt Binaries License: see WINTUN-COPYING from the verified upstream archive
EOF
  fi

  if [[ "${goos}" == "darwin" ]]; then
    printf '%s\n' "The macOS utun backend requires the documented privileged or Network Extension deployment profile." >> "${package_dir}/NATIVE-WIREGUARD.md"
  fi
  if [[ "${goos}" == "windows" ]]; then
    (cd "${stage_dir}" && zip -q -r "${root_dir}/${out_dir}/tunnel-${suffix}.zip" "tunnel-${suffix}")
  else
    tar -C "${stage_dir}" -czf "${root_dir}/${out_dir}/tunnel-${suffix}.tar.gz" "tunnel-${suffix}"
  fi
}

build_target linux amd64 linux-amd64
build_target windows amd64 windows-amd64
build_target darwin arm64 darwin-arm64

(
  cd "${root_dir}/${out_dir}"
  sha256sum tunnel-*.tar.gz tunnel-*.zip > SHA256SUMS
)
