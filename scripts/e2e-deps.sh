#!/usr/bin/env bash
# Fetch rwa-platform-evm v4.0.0 and the contract libraries for the end-to-end tests
set -euo pipefail

commit=2213e2e2162efff3460aa018d14777cc50b0fe5e
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.deps/rwa-platform-evm"

if [ ! -d "$dir/.git" ]; then
    git init -q "$dir"
    git -C "$dir" remote add origin https://github.com/DevLab-RWA/rwa-platform-evm.git
fi
git -C "$dir" fetch -q --depth 1 origin "$commit"
git -C "$dir" checkout -q "$commit"

cd "$dir/contracts"
[ -d lib/openzeppelin-contracts ] || forge install --no-git --shallow OpenZeppelin/openzeppelin-contracts@v5.6.1
[ -d lib/forge-std ] || forge install --no-git --shallow foundry-rs/forge-std@v1.16.2
