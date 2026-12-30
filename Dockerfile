# syntax=docker/dockerfile:1.12
#
# MongoDB management portal images.
#
#   --target production  (default)  Chainguard static: the binary, CA bundle,
#                                    tzdata. No shell, no package manager.
#   --target debug                   Same binary plus approved troubleshooting
#                                    tools (busybox, curl, dig, openssl, ss/ip,
#                                    ps, jq, mongosh). No package manager.
#
# Both variants contain the identical compiled application. Base images are
# pinned by digest; update them with Dependabot or `crane digest`.

ARG NODE_IMAGE=cgr.dev/chainguard/node:latest-dev@sha256:8e34ebb063dd6af4232c01466eb3813dc94ff68d06ed624652830427e032d64b
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG WOLFI_IMAGE=cgr.dev/chainguard/wolfi-base:latest@sha256:81211e15a86ea1d5357f284482af45730c51de45eaf10ad9ce205d6bfc2df323
ARG STATIC_IMAGE=cgr.dev/chainguard/static:latest@sha256:17367e4d3ae2b46c3290858e483fac09be085c92b372360fe3bf6a6150848fde

# ---------------------------------------------------------------- frontend
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
# Throwaway build stage: root is only used to write the build directory.
# hadolint ignore=DL3002
USER root
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ----------------------------------------------------------------- backend
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY --from=web /web/dist ./internal/webui/dist
RUN GOMAXPROCS=2 CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/mongo-portal ./cmd/portal

# ------------------------------------------------------ debug: tool rootfs
# Packages are installed into an empty root for the *target* architecture,
# so no emulation is needed and apk-tools itself is not part of the image.
# The apk database is kept so scanners and SBOM tools see every package.
FROM --platform=$BUILDPLATFORM ${WOLFI_IMAGE} AS debug-rootfs
ARG TARGETARCH
SHELL ["/bin/sh", "-o", "pipefail", "-c"]
# Wolfi is a rolling distribution: package versions are fixed by the
# digest-pinned base image's repository snapshot at build time and recorded
# in the image's apk database and SBOM. SHELL above enables pipefail
# (busybox sh supports it; hadolint only recognises bash/ash for DL4006).
# hadolint ignore=DL3018,DL4006
RUN set -eu; \
    case "${TARGETARCH}" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) echo "unsupported ${TARGETARCH}"; exit 1 ;; esac; \
    mkdir -p /rootfs; \
    apk add --root /rootfs --initdb --arch "${arch}" --no-cache --no-scripts \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
      wolfi-baselayout ca-certificates-bundle tzdata glibc libgcc libstdc++ \
      busybox curl bind-tools openssl iproute2 procps jq; \
    # --no-scripts skips busybox's applet-symlink trigger; create the links
    # from the target package's own applet list (paths are relative; /bin and
    # /sbin are relative symlinks to usr/bin in Wolfi).
    bb=usr/bin/busybox; \
    test -x "/rootfs/${bb}"; \
    list=/rootfs/etc/busybox-paths.d/busybox; \
    if [ ! -s "$list" ]; then busybox --list-full > /tmp/applets; list=/tmp/applets; fi; \
    sed 's#^/##' "$list" | while read -r applet; do \
      [ -n "${applet}" ] || continue; \
      if [ ! -e "/rootfs/${applet}" ] && [ ! -L "/rootfs/${applet}" ]; then \
        mkdir -p "/rootfs/$(dirname "${applet}")"; ln -s "/${bb}" "/rootfs/${applet}"; \
      fi; \
    done; \
    test -e /rootfs/bin/sh; \
    rm -rf /rootfs/var/cache/apk /rootfs/etc/apk/cache

# ---------------------------------------------- debug: official mongosh CLI
FROM --platform=$BUILDPLATFORM ${WOLFI_IMAGE} AS mongosh
ARG TARGETARCH
ARG MONGOSH_VERSION=2.13.0
ARG MONGOSH_SHA256_AMD64=b2089e67641a28aa621476c4d62c69f66b9a41484baba24d8a8b1f5f96e92d0b
ARG MONGOSH_SHA256_ARM64=a124ec6680c70ceabc61696bbd110f0da05d7c52524ed402ae9511b5aec7fe32
SHELL ["/bin/sh", "-o", "pipefail", "-c"]
# curl is only used in this throwaway download stage; the artifact is
# verified against the pinned SHA-256 above. pipefail is set via SHELL.
# hadolint ignore=DL3018,DL4006
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) a=x64; sum="${MONGOSH_SHA256_AMD64}" ;; \
      arm64) a=arm64; sum="${MONGOSH_SHA256_ARM64}" ;; \
      *) exit 1 ;; esac; \
    apk add --no-cache curl; \
    curl -fsSL --proto '=https' --tlsv1.2 -o /tmp/mongosh.tgz \
      "https://downloads.mongodb.com/compass/mongosh-${MONGOSH_VERSION}-linux-${a}.tgz"; \
    echo "${sum}  /tmp/mongosh.tgz" | sha256sum -c -; \
    mkdir -p /out /tmp/x; tar -xzf /tmp/mongosh.tgz -C /tmp/x --strip-components=1; \
    install -m 0755 /tmp/x/bin/mongosh /out/mongosh; \
    install -m 0644 /tmp/x/LICENSE-mongosh /out/LICENSE-mongosh; \
    install -m 0644 /tmp/x/.sbom.json /out/mongosh.sbom.json

# -------------------------------------------------------------- debug image
# Build SQLite 3.55.0 with 13 pinned upstream backports, keeping the upstream ABI.
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc AS sqlite-build
RUN apk add --no-cache build-base sqlite-libs=3.55.0-r0 readline-dev patch binutils python3 tcl-dev unzip gawk
WORKDIR /build
ADD --checksum=sha256:1d9c4569215c99f8e8e1c4a8aa405a89105de45bb1ce010a6bfba9dfa74049e8 https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz sqlite.tgz
ADD --checksum=sha256:4830e2ce627094be922e9f6ecb76eebd2bfa0cd7b380bb9082512959c3e95cce https://github.com/sqlite/sqlite/commit/3504ed01978e059f6cdc1610d91e6ce77b59cd2b.patch 152923.patch
ADD --checksum=sha256:e3b32a94be1f904b073bf45bd0dbac19dab23658bd010dc464d67e19dced9efb https://github.com/sqlite/sqlite/commit/028c36f0c9d947aae67fe00aa37b7464c6596d7a.patch 154741.patch
ADD --checksum=sha256:104d79ae121b5c9736413ecf684a8fbcd7ac81f7969617983434aeb9f69cc1c0 https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e.patch 154740.patch
ADD --checksum=sha256:0a0e696633ed80f934a94b218636d4f70d02eb590c64a2601f0621007e4aa126 https://github.com/sqlite/sqlite/commit/2f98790dd224128726c92a5771334d50fbab5f3a.patch 154739.patch
ADD --checksum=sha256:6943d501ffd58b7ba814f1eb0fc9d2ed1bfe6c6ff6e138620499473d6246441c https://github.com/sqlite/sqlite/commit/ef6e3bae4ef5aa837eb6a0eee60c2a570c1bfe78.patch follow-recursive-fts5-content-table.patch
ADD --checksum=sha256:67590ed435cbaa0acc49bc6c4543d0e26af18e646a6e7b1eaa53417e8e270dd7 https://github.com/sqlite/sqlite/commit/f9cbbafe7690782bd10369169e0576fbdc771180.patch follow-fts5-content-rowid-check.patch
ADD --checksum=sha256:2a4dbe9a39435fb23400dbd83fb1e37953dfe7287452bbde452c293968fcfddb https://github.com/sqlite/sqlite/commit/64d79a5962b8ab0dbc77526a41efdc3002c740b6.patch follow-result-value-no-pointer.patch
ADD --checksum=sha256:8c8d21165c63f22890c2c5e54907fd8d9f1fffbea5da35777948ca2069b5b639 https://github.com/sqlite/sqlite/commit/ba0c2b9d4a8f3a74f72b5b6ba05bfc3b711740ed.patch follow-fts5-aux-cursor-eof-recheck.patch
ADD --checksum=sha256:48ae7003a9165176f90a968be0ac385c9d143d5117a3415f5871e4b757eec44a https://github.com/sqlite/sqlite/commit/16f67c7617d001c700c2d21720dd835aeca9239c.patch token-eof.patch
ADD --checksum=sha256:71c0fb95364b6d4105da06a99e634e9077233d4828e9fe224ce7fa5a3453b1e5 https://github.com/sqlite/sqlite/commit/a15b130777d681d6c5c4667282cc16cc1190ae36.patch index-colset.patch
ADD --checksum=sha256:5d829aa64862b16cd30631b2ecae5243515742ee7491af423df654412dc89dc3 https://github.com/sqlite/sqlite/commit/152da2a6123ffc311ffdf24a843fe0f3360a43c0.patch merge-64.patch
ADD --checksum=sha256:2b8a416fb8b7161e41a938ca06d777fa08f6764fcfc0a9cc56fb8b762ae3ee68 https://github.com/sqlite/sqlite/commit/9191c5ff8636ffec6551f95038c2975f102153c0.patch index-overread.patch
ADD --checksum=sha256:9c812337be3f1064434fa410d861e87d78ce400a34472aebd883b3a41eaa1a8f https://github.com/sqlite/sqlite/commit/e11b6757431909b93c13ba7b7787669251cf0a35.patch vocab-uaf.patch
COPY build/sqlite/apply-sqlite.py build/sqlite/compile.sh build/sqlite/verify.sh ./
RUN --network=none sh compile.sh && sh verify.sh

FROM scratch AS debug
ARG VERSION=dev
ARG COMMIT=unknown
COPY --from=debug-rootfs /rootfs/ /
COPY --from=sqlite-build /pkg/usr/lib/libsqlite3.so.3.55.0 /usr/lib/libsqlite3.so.3.55.0
COPY --from=mongosh /out/mongosh /usr/bin/mongosh
COPY --from=mongosh /out/LICENSE-mongosh /usr/share/licenses/mongosh/LICENSE
COPY --from=mongosh /out/mongosh.sbom.json /usr/share/licenses/mongosh/sbom.json
COPY --from=build /out/mongo-portal /usr/bin/mongo-portal
# HOME and TMPDIR point to /tmp, which is an emptyDir in Kubernetes, so the
# image works with an arbitrary UID and a read-only root filesystem.
ENV HOME=/tmp TMPDIR=/tmp SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt PATH=/usr/bin:/bin:/usr/sbin:/sbin
LABEL org.opencontainers.image.title="mongo-portal-debug" \
      org.opencontainers.image.description="MongoDB management portal (diagnostic variant)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.source="https://github.com/krishnamanaiducloud/mongo-portal" \
      org.opencontainers.image.url="https://github.com/krishnamanaiducloud/mongo-portal" \
      org.opencontainers.image.vendor="Mohankrishna" \
      org.opencontainers.image.authors="Mohankrishna"
USER 65532:0
EXPOSE 8080 9090
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/bin/mongo-portal", "healthcheck"]
ENTRYPOINT ["/usr/bin/mongo-portal"]

# --------------------------------------------------------- production image
FROM ${STATIC_IMAGE} AS production
ARG VERSION=dev
ARG COMMIT=unknown
COPY --from=build /out/mongo-portal /usr/bin/mongo-portal
ENV HOME=/tmp TMPDIR=/tmp
LABEL org.opencontainers.image.title="mongo-portal" \
      org.opencontainers.image.description="MongoDB management portal" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.source="https://github.com/krishnamanaiducloud/mongo-portal" \
      org.opencontainers.image.url="https://github.com/krishnamanaiducloud/mongo-portal" \
      org.opencontainers.image.vendor="Mohankrishna" \
      org.opencontainers.image.authors="Mohankrishna"
USER 65532:0
EXPOSE 8080 9090
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/bin/mongo-portal", "healthcheck"]
ENTRYPOINT ["/usr/bin/mongo-portal"]
