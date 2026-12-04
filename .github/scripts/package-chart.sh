#!/usr/bin/env bash
# Packages the Helm chart as signing-server-<version>.tgz in the current
# directory. The chart's default image is set to <image-repository>:<version>,
# which edits chart/values.yaml in place.
set -euo pipefail

[[ $# == 2 ]] || { echo "Usage: $0 <version> <image-repository>" >&2; exit 2; }
version="$1"
image_repository="$2"

sed -i \
  -e "s|^  repository: ~$|  repository: ${image_repository}|" \
  -e "s|^  tag: ~$|  tag: \"${version}\"|" \
  chart/values.yaml
grep -qxF "  repository: ${image_repository}" chart/values.yaml
grep -qxF "  tag: \"${version}\"" chart/values.yaml
helm package chart --version "${version}" --app-version "${version}"
