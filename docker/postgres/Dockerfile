# The pinned upstream postgres:16-alpine, plus the Alpine package fixes that
# upstream has not rebuilt in yet (openssl, libxml2, musl, busybox).
# Not fixed here: gosu is built on Go 1.24.6 (1.20, the newest release, too).
# To update the base, take the new digest from
# `docker buildx imagetools inspect postgres:16-alpine`.
FROM postgres:16-alpine@sha256:f377d590e5474681d4d7838635031a2b50647923b7abfa803ce9b5ff35d5c663
RUN apk upgrade --no-cache
