#!/usr/bin/env bash
# Builds the Android app (android/) with the Rust client library inside it.
#
#   scripts/build-android.sh            debug APK (signed with the debug key)
#   scripts/build-android.sh release    release APK
#
# Needs: the Android NDK (ANDROID_NDK_HOME, or the newest one under
# $ANDROID_HOME/ndk), cargo-ndk (cargo install cargo-ndk), the Rust targets
# below (rustup target add ...), Gradle 8.11+ and a JDK 17.
#
# A release APK is signed only when RDPGATE_ANDROID_KEYSTORE,
# RDPGATE_ANDROID_KEYSTORE_PASSWORD, RDPGATE_ANDROID_KEY_ALIAS and
# RDPGATE_ANDROID_KEY_PASSWORD are set; otherwise Gradle leaves it unsigned.
# Releases are built and signed by .github/workflows/release.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

variant="${1:-debug}"
case "$variant" in
  debug) task=assembleDebug ;;
  release) task=assembleRelease ;;
  *) echo "usage: $0 [debug|release]" >&2; exit 2 ;;
esac

die() { echo "error: $*" >&2; exit 1; }

TARGETS=(aarch64-linux-android armv7-linux-androideabi x86_64-linux-android)
ABIS=(arm64-v8a armeabi-v7a x86_64)

command -v cargo >/dev/null || die "cargo not found: install Rust from https://rustup.rs"
cargo ndk --version >/dev/null 2>&1 || die "cargo-ndk not found: run 'cargo install cargo-ndk'"

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [ -n "$sdk" ] && [ -d "$sdk/ndk" ]; then
    # shellcheck disable=SC2012 # NDK folders are plain version numbers
    newest=$(ls -1 "$sdk/ndk" | sort -V | tail -1)
    [ -n "$newest" ] && export ANDROID_NDK_HOME="$sdk/ndk/$newest"
  fi
fi
[ -n "${ANDROID_NDK_HOME:-}" ] && [ -d "$ANDROID_NDK_HOME" ] \
  || die "Android NDK not found: set ANDROID_NDK_HOME, or install the NDK with Android Studio's SDK Manager (SDK Tools > NDK)"

if command -v rustup >/dev/null; then
  installed=$(rustup target list --installed)
  for t in "${TARGETS[@]}"; do
    grep -qx "$t" <<<"$installed" || die "Rust target $t missing: run 'rustup target add ${TARGETS[*]}'"
  done
fi

command -v gradle >/dev/null || die "gradle not found: install Gradle 8.11+ (https://gradle.org/install/) and a JDK 17"

echo "==> Native libraries (${ABIS[*]})"
ndk_args=()
for a in "${ABIS[@]}"; do ndk_args+=(-t "$a"); done
cargo ndk "${ndk_args[@]}" -o android/app/src/main/jniLibs build --release -p rdpgate-android

echo "==> APK ($variant)"
gradle -p android "$task"

echo
ls -1 "android/app/build/outputs/apk/$variant/"*.apk
