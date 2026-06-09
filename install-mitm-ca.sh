#!/usr/bin/env bash
set -euo pipefail

HOST="${1:-dl.k8s.io}"
PORT="${2:-443}"
WORKDIR="${3:-./mitm-ca-${HOST}}"
INSTALL_MODE="${INSTALL_MODE:-all-ca}"   # all-ca | root-only | intermediate-only
VERIFY_URL="${VERIFY_URL:-https://${HOST}}"

mkdir -p "$WORKDIR"
CHAIN_FILE="${WORKDIR}/chain.pem"
CERT_DIR="${WORKDIR}/certs"
mkdir -p "$CERT_DIR"

log() {
  echo "[+] $*"
}

warn() {
  echo "[!] $*" >&2
}

err() {
  echo "[x] $*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || err "缺少命令: $1"
}

need_cmd openssl
need_cmd awk
need_cmd sed
need_cmd grep

log "抓取证书链: ${HOST}:${PORT}"

if ! openssl s_client -connect "${HOST}:${PORT}" -servername "${HOST}" -showcerts </dev/null >"${CHAIN_FILE}" 2>/dev/null; then
  err "无法连接 ${HOST}:${PORT} 或抓取证书链失败"
fi

if ! grep -q "BEGIN CERTIFICATE" "${CHAIN_FILE}"; then
  err "未从 openssl 输出中找到证书"
fi

log "拆分证书链到 ${CERT_DIR}"

awk '
  /BEGIN CERTIFICATE/ {n++; out=sprintf("'"${CERT_DIR}"'/cert-%02d.pem", n)}
  {if (out) print > out}
  /END CERTIFICATE/ {out=""}
' "${CHAIN_FILE}"

shopt -s nullglob
CERT_FILES=("${CERT_DIR}"/cert-*.pem)
shopt -u nullglob

[[ ${#CERT_FILES[@]} -gt 0 ]] || err "没有成功拆分出证书文件"

log "共发现 ${#CERT_FILES[@]} 张证书"

declare -a CA_CERTS=()
declare -a ROOT_CERTS=()
declare -a INTERMEDIATE_CERTS=()
declare -a LEAF_CERTS=()

print_cert_info() {
  local cert="$1"
  local subject issuer bc ski aki fp serial
  subject="$(openssl x509 -in "$cert" -noout -subject | sed 's/^subject=//')"
  issuer="$(openssl x509 -in "$cert" -noout -issuer | sed 's/^issuer=//')"
  fp="$(openssl x509 -in "$cert" -noout -fingerprint -sha256 | sed 's/^sha256 Fingerprint=//I')"
  serial="$(openssl x509 -in "$cert" -noout -serial | sed 's/^serial=//')"
  bc="$(openssl x509 -in "$cert" -noout -text | awk '/Basic Constraints/{getline; print}' | sed 's/^[[:space:]]*//')"
  ski="$(openssl x509 -in "$cert" -noout -text | awk '/Subject Key Identifier/{getline; print}' | sed 's/^[[:space:]]*//')"
  aki="$(openssl x509 -in "$cert" -noout -text | awk '/Authority Key Identifier/{getline; getline; print}' | sed 's/^[[:space:]]*//')"

  echo "文件: $cert"
  echo "  Subject: $subject"
  echo "  Issuer : $issuer"
  echo "  Serial : $serial"
  echo "  SHA256 : $fp"
  echo "  BC     : ${bc:-N/A}"
  echo "  SKI    : ${ski:-N/A}"
  echo "  AKI    : ${aki:-N/A}"
}

is_ca_cert() {
  local cert="$1"
  openssl x509 -in "$cert" -noout -text | grep -A1 "Basic Constraints" | grep -q "CA:TRUE"
}

is_self_signed() {
  local cert="$1"
  local subj iss
  subj="$(openssl x509 -in "$cert" -noout -subject | sed 's/^subject=//')"
  iss="$(openssl x509 -in "$cert" -noout -issuer | sed 's/^issuer=//')"
  [[ "$subj" == "$iss" ]]
}

for cert in "${CERT_FILES[@]}"; do
  echo "--------------------------------------------------"
  print_cert_info "$cert"

  if is_ca_cert "$cert"; then
    CA_CERTS+=("$cert")
    if is_self_signed "$cert"; then
      ROOT_CERTS+=("$cert")
      echo "  类型   : Root CA (自签名)"
    else
      INTERMEDIATE_CERTS+=("$cert")
      echo "  类型   : Intermediate CA"
    fi
  else
    LEAF_CERTS+=("$cert")
    echo "  类型   : Leaf / Server Cert"
  fi
done

echo "--------------------------------------------------"
log "统计结果:"
echo "  Leaf 证书        : ${#LEAF_CERTS[@]}"
echo "  CA 证书          : ${#CA_CERTS[@]}"
echo "  Root CA          : ${#ROOT_CERTS[@]}"
echo "  Intermediate CA  : ${#INTERMEDIATE_CERTS[@]}"

declare -a INSTALL_CERTS=()

case "$INSTALL_MODE" in
  all-ca)
    INSTALL_CERTS=("${CA_CERTS[@]}")
    ;;
  root-only)
    INSTALL_CERTS=("${ROOT_CERTS[@]}")
    ;;
  intermediate-only)
    INSTALL_CERTS=("${INTERMEDIATE_CERTS[@]}")
    ;;
  *)
    err "未知 INSTALL_MODE: $INSTALL_MODE，可选 all-ca|root-only|intermediate-only"
    ;;
esac

[[ ${#INSTALL_CERTS[@]} -gt 0 ]] || err "没有可安装的 CA 证书"

detect_os() {
  if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    echo "${ID:-unknown}|${ID_LIKE:-}"
  else
    echo "unknown|"
  fi
}

install_debian_like() {
  local cert="$1"
  local base
  base="$(basename "$cert" .pem)"
  local dest="/usr/local/share/ca-certificates/${base}.crt"
  sudo cp "$cert" "$dest"
  sudo chmod 0644 "$dest"
  log "已复制到 $dest"
}

install_rhel_like() {
  local cert="$1"
  local base
  base="$(basename "$cert" .pem)"
  local dest="/etc/pki/ca-trust/source/anchors/${base}.crt"
  sudo cp "$cert" "$dest"
  sudo chmod 0644 "$dest"
  log "已复制到 $dest"
}

install_suse_like() {
  local cert="$1"
  local base
  base="$(basename "$cert" .pem)"
  local dest="/etc/pki/trust/anchors/${base}.crt"
  sudo cp "$cert" "$dest"
  sudo chmod 0644 "$dest"
  log "已复制到 $dest"
}

refresh_trust() {
  local osinfo id like
  osinfo="$(detect_os)"
  id="${osinfo%%|*}"
  like="${osinfo#*|}"

  case "$id" in
    ubuntu|debian|alpine)
      sudo update-ca-certificates
      ;;
    rhel|centos|rocky|almalinux|fedora)
      sudo update-ca-trust force-enable || true
      sudo update-ca-trust
      ;;
    sles|opensuse*|opensuse-leap|opensuse-tumbleweed)
      sudo update-ca-certificates
      ;;
    *)
      if [[ "$like" == *debian* ]]; then
        sudo update-ca-certificates
      elif [[ "$like" == *rhel* || "$like" == *fedora* ]]; then
        sudo update-ca-trust force-enable || true
        sudo update-ca-trust
      elif [[ "$like" == *suse* ]]; then
        sudo update-ca-certificates
      else
        err "不支持的 Linux 发行版: id=$id like=$like"
      fi
      ;;
  esac
}

install_cert() {
  local cert="$1"
  local osinfo id like
  osinfo="$(detect_os)"
  id="${osinfo%%|*}"
  like="${osinfo#*|}"

  case "$id" in
    ubuntu|debian|alpine)
      install_debian_like "$cert"
      ;;
    rhel|centos|rocky|almalinux|fedora)
      install_rhel_like "$cert"
      ;;
    sles|opensuse*|opensuse-leap|opensuse-tumbleweed)
      install_suse_like "$cert"
      ;;
    *)
      if [[ "$like" == *debian* ]]; then
        install_debian_like "$cert"
      elif [[ "$like" == *rhel* || "$like" == *fedora* ]]; then
        install_rhel_like "$cert"
      elif [[ "$like" == *suse* ]]; then
        install_suse_like "$cert"
      else
        err "不支持的 Linux 发行版: id=$id like=$like"
      fi
      ;;
  esac
}

log "准备安装以下 CA 证书（模式: ${INSTALL_MODE}）:"
for cert in "${INSTALL_CERTS[@]}"; do
  subj="$(openssl x509 -in "$cert" -noout -subject | sed 's/^subject=//')"
  iss="$(openssl x509 -in "$cert" -noout -issuer | sed 's/^issuer=//')"
  fp="$(openssl x509 -in "$cert" -noout -fingerprint -sha256 | sed 's/^sha256 Fingerprint=//I')"
  echo "  - $(basename "$cert")"
  echo "    Subject: $subj"
  echo "    Issuer : $iss"
  echo "    SHA256 : $fp"
done

if [[ "${AUTO_YES:-0}" != "1" ]]; then
  echo
  read -r -p "确认安装这些证书到系统信任库？[y/N] " ans
  case "$ans" in
    y|Y|yes|YES) ;;
    *) err "用户取消" ;;
  esac
fi

for cert in "${INSTALL_CERTS[@]}"; do
  install_cert "$cert"
done

log "刷新系统 CA 信任库"
refresh_trust

echo
log "验证 openssl"
openssl s_client -connect "${HOST}:${PORT}" -servername "${HOST}" </dev/null 2>/dev/null | grep -E "Verify return code|issuer=|subject=" || true

echo
if command -v curl >/dev/null 2>&1; then
  log "验证 curl: ${VERIFY_URL}"
  curl -Iv "${VERIFY_URL}" || warn "curl 验证失败，请检查是否还缺少其他证书或程序未使用系统 trust store"
else
  warn "系统未安装 curl，跳过 curl 验证"
fi

echo
log "完成。工作目录: ${WORKDIR}"
log "证书链文件: ${CHAIN_FILE}"
log "拆分证书目录: ${CERT_DIR}"
