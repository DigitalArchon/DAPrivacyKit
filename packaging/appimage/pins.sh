# shellcheck shell=bash disable=SC2034
# Everything the AppImage build downloads, pinned. Change these deliberately: a new value means
# a different AppImage. (Sourced by build-appimage.sh on the host and build.sh in the container.)

# Ubuntu 24.04 base image, by digest; GLib 2.80 here is the oldest GLib the AppImage runs on
BASE_IMAGE="docker.io/library/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18"
# build tools come from the Ubuntu archive as it was at this moment (snapshot.ubuntu.com)
APT_SNAPSHOT="20261218T000000Z"

# Python, from python-build-standalone (relocatable, built for old glibc)
PBS_URL="https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.12.16%2B20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
PBS_SHA256="9c494efad4224aa6f6ed2e0083ff26abd2a743c6698451fd99758974b453a617"

# AppImage type 2 runtime, static (no libfuse2 needed on the host). The newest dated release: only `continuous`,
# a build whose file changes under the same URL, is newer (checked 2026-12-19: its one change of substance makes
# APPIMAGE_EXTRACT_AND_RUN's folder in /tmp 0700 instead of 0755, and the AppImage's contents are public anyway)
RUNTIME_URL="https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64"
RUNTIME_SHA256="2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d"
