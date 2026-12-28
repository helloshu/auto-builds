#!/usr/bin/env bash
# Install Android SDK/NDK components directly via preinstalled sdkmanager.

set -euo pipefail

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "${SDK}" ]; then
  echo "[android-sdk] ERROR: ANDROID_HOME/ANDROID_SDK_ROOT is not set" >&2
  exit 2
fi

SDKM="$(find "${SDK}/cmdline-tools" -type f -path '*/bin/sdkmanager' 2>/dev/null | sort -V | tail -n 1 || true)"
if [ -z "${SDKM}" ] || [ ! -x "${SDKM}" ]; then
  SDKM="$(command -v sdkmanager || true)"
fi
if [ -z "${SDKM}" ]; then
  echo "[android-sdk] ERROR: sdkmanager not found under ${SDK}" >&2
  exit 2
fi

yes | "${SDKM}" --licenses > /dev/null 2>&1 || true

LOG_FILE="$(mktemp)"
trap 'rm -f "${LOG_FILE}"' EXIT

is_version_pinned_pkg() {
  case "$1" in
    *\;latest) return 1 ;;
    *\;*) return 0 ;;
    *) return 1 ;;
  esac
}

install_pkg() {
  local pkg="$1"
  local attempt extra
  # Retry the stable channel first so transient mirror/network blips never silently fall back.
  for attempt in 1 2 3; do
    if "${SDKM}" --install "${pkg}" > "${LOG_FILE}" 2>&1; then
      echo "[android-sdk] installed ${pkg} (stable)"
      return 0
    fi
    if grep -qiE 'Failed to find package|Unable to resolve' "${LOG_FILE}"; then
      break
    fi
    if [ "${attempt}" -lt 3 ]; then
      echo "[android-sdk] transient error installing ${pkg} (attempt ${attempt}/3), retrying stable channel..." >&2
      sleep $((attempt * 5))
    fi
  done

  # Only try obsolete/preview channels when the exact package ID is absent from the stable channel,
  # and never use channel 3 (Canary) for unversioned or `;latest` package selectors.
  if grep -qiE 'Failed to find package|Unable to resolve' "${LOG_FILE}"; then
    local fallbacks=("--channel=2 --include_obsolete")
    if is_version_pinned_pkg "${pkg}" || [ "${ALLOW_PREVIEW_CHANNEL:-false}" = "true" ]; then
      fallbacks+=("--channel=3")
    fi
    for extra in "${fallbacks[@]}"; do
      # shellcheck disable=SC2086
      if "${SDKM}" --install ${extra} "${pkg}" > "${LOG_FILE}" 2>&1; then
        echo "[android-sdk] installed ${pkg} (${extra})"
        return 0
      fi
    done
  fi

  tail -n 10 "${LOG_FILE}" >&2 || true
  return 1
}

for pkg in "$@"; do
  if ! install_pkg "${pkg}"; then
    case "${pkg}" in
      platforms\;android-[0-9]*) install_pkg "${pkg}.0" ;;
      *) exit 1 ;;
    esac
  fi
  case "${pkg}" in
    ndk\;*)
      ndk_ver="${pkg#ndk;}"
      if [ -n "${GITHUB_ENV:-}" ]; then
        {
          echo "ANDROID_NDK_HOME=${SDK}/ndk/${ndk_ver}"
          echo "ANDROID_NDK_ROOT=${SDK}/ndk/${ndk_ver}"
        } >> "${GITHUB_ENV}"
      fi
      ;;
  esac
done
