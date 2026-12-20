# teesta downloads no tool, so the image carries the three that it runs: the
# Docker CLI of the base image, and Packer and cosign, copied unchanged from
# the images that their projects publish, each with the license text of its
# image. The Docker daemon is the one of the host, through its socket.
#
# The build context is the directory that .github/release/build.sh wrote; the
# named context "source" is this repository, for the license of teesta:
#   docker buildx build --build-context source=. --file Dockerfile dist
FROM hashicorp/packer:1.16.3@sha256:c121d98042d4a720a8028cf077aeb66f22cffaa2db26bcfaf17050ae39d859c0 AS packer
FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d AS cosign

FROM docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439

ARG TARGETARCH
ARG VERSION
ARG COMMIT

# teesta is under the MIT License, Packer under the Business Source License
# 1.1 of its licensor, cosign and the Docker CLI under the Apache License 2.0.
# https://teesta.io/project/legal/ states what that means for the image.
LABEL org.opencontainers.image.title="TEESTA" \
	org.opencontainers.image.description="Trusted execution images, built with care. Contains Packer (BUSL-1.1) and cosign (Apache-2.0) as published by their projects." \
	org.opencontainers.image.source="https://github.com/shore-technologies/teesta" \
	org.opencontainers.image.documentation="https://teesta.io/project/legal/" \
	org.opencontainers.image.version="${VERSION}" \
	org.opencontainers.image.revision="${COMMIT}" \
	org.opencontainers.image.licenses="MIT AND BUSL-1.1 AND Apache-2.0"

COPY --from=packer /bin/packer /usr/local/bin/packer
COPY --from=packer /usr/share/doc/Packer/LICENSE.txt /usr/share/licenses/packer/LICENSE.txt
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
COPY --from=cosign /usr/share/common-licenses/Apache-2.0 /usr/share/licenses/cosign/LICENSE
COPY --from=source LICENSE /usr/share/licenses/teesta/LICENSE
COPY teesta-linux-${TARGETARCH} /usr/local/bin/teesta

# teesta keeps its working files in .teesta of the working directory instead
# of the cache directory of the user. The build container is started by the
# Docker daemon of the host, which mounts the unpacked pipeline by its path:
# the files have to lie where the host has them too, which is the project
# directory that the caller mounts at its own path and makes the working
# directory.
ENV TEESTA_CACHE_DIR=.teesta

ENTRYPOINT ["/usr/local/bin/teesta"]
