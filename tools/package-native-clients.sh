#!/usr/bin/env bash
set -euo pipefail

version="${VERSION:-dev}"
out_dir="${OUT_DIR:-dist}"
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stage_dir="$(mktemp -d)"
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
  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}"     go build -trimpath -ldflags "-s -w"     -o "${package_dir}/tunnel-client${exe_suffix}" "${root_dir}/cmd/tunnel-client"
  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}"     go build -trimpath -ldflags "-s -w"     -o "${package_dir}/tunnel-server${exe_suffix}" "${root_dir}/cmd/tunnel-server"
  cp "${root_dir}/deploy/native-wireguard/${goos}.md" "${package_dir}/NATIVE-WIREGUARD.md"
  if [[ "${goos}" == "linux" ]]; then
    cp "${root_dir}/deploy/install-client-linux.sh" "${package_dir}/install-client-linux.sh"
    cp "${root_dir}/deploy/tunnel-client.service" "${package_dir}/tunnel-client.service"
  fi
  printf '%s\n' "${version}" > "${package_dir}/VERSION"
  if [[ "${goos}" == "windows" ]]; then
    printf '%s\n' "Install the pinned Wintun runtime DLL beside tunnel-client.exe before starting the client." >> "${package_dir}/NATIVE-WIREGUARD.md"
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
