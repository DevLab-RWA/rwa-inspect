#!/bin/sh
# Builds release binaries and SHA256SUMS into dist/
set -eu

version=${1:?usage: scripts/build-release.sh <version>}
cd "$(dirname "$0")/.."

# Assembly in a dependency embeds the module cache path, so the path is fixed.
# mkdir fails if another build or user holds it.
work=/tmp/rwa-inspect-build
mkdir -m 700 "$work"
trap 'chmod -R u+w "$work" && rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

export GOMODCACHE="$work/mod" GOCACHE="$work/cache" GOENV=off GOFLAGS= GOEXPERIMENT= GOWORK=off
export GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0

rm -rf dist
mkdir dist
for target in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64; do
	os=${target%/*} arch=${target#*/} name=${target%/*} suffix=
	case $os in
	darwin) name=macos ;;
	windows) suffix=.exe ;;
	esac
	GOOS=$os GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X main.release=$version" \
		-o "dist/rwa-inspect_${version}_${name}_${arch}${suffix}" ./cmd/rwa-inspect
done
cd dist
if command -v sha256sum >/dev/null; then
	sha256sum rwa-inspect_* >SHA256SUMS
else
	shasum -a 256 rwa-inspect_* >SHA256SUMS
fi