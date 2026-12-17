#!/usr/bin/env bash
set -euo pipefail

dnf install -y \
  aws-nitro-enclaves-cli \
  aws-nitro-enclaves-cli-devel \
  docker \
  jq \
  python3 \
  tar

dnf clean all
nitro-cli --version
