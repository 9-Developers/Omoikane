#!/usr/bin/env bash
set -euo pipefail

# The go/freebsd image supplies Go and FreeBSD tar (including ZIP support).
export CGO_ENABLED=0
mkdir -p dist
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT

for target in freebsd/amd64 freebsd/arm64 linux/amd64 linux/arm64 darwin/arm64 windows/amd64 windows/arm64; do
	os="${target%/*}"
	arch="${target#*/}"
	name="omoikane-${os}-${arch}"
	package="$staging/$name"
	mkdir -p "$package"
	binary=omoikane
	if [[ "$os" == windows ]]; then
		binary=omoikane.exe
	fi

	echo "Building $target"
	GOOS="$os" GOARCH="$arch" go build -trimpath -o "$package/$binary" ./cmd/omoikane
	cp LICENSE "$package/LICENSE"

	if [[ "$os" == windows ]]; then
		tar --format zip -cf "dist/$name.zip" -C "$staging" "$name"
	else
		tar -czf "dist/$name.tar.gz" -C "$staging" "$name"
	fi
done

node --input-type=module <<'NODE'
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';

const files = readdirSync('dist').filter(name => /\.(tar\.gz|zip)$/.test(name)).sort();
const checksums = files.map(name =>
  `${createHash('sha256').update(readFileSync(`dist/${name}`)).digest('hex')}  ${name}\n`
).join('');
writeFileSync('dist/SHA256SUMS', checksums);
NODE
