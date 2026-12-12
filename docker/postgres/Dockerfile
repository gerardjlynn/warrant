# The pinned upstream postgres:16-alpine, plus the Alpine package fixes that
# upstream has not rebuilt in yet (openssl, libxml2; musl and busybox once
# Alpine ships them).
# gosu is removed: the entrypoint only uses it to drop root, and this image
# starts as the postgres user instead. gosu's own Go stdlib (1.24.6, in 1.20 as
# well) carried most of the image's critical and high findings. The image is
# flattened so the removed binary isn't left in a lower layer.
# To update the base, take the new digest from
# `docker buildx imagetools inspect postgres:16-alpine`, and copy its config
# (`docker inspect`) if Env, Entrypoint or Cmd changed.
FROM postgres:16-alpine@sha256:f377d590e5474681d4d7838635031a2b50647923b7abfa803ce9b5ff35d5c663 AS base
RUN apk upgrade --no-cache && rm /usr/local/bin/gosu

FROM scratch
COPY --from=base / /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=en_US.utf8 \
    PG_MAJOR=16 \
    PG_VERSION=16.16 \
    PGDATA=/var/lib/postgresql/data
VOLUME /var/lib/postgresql/data
EXPOSE 5432
STOPSIGNAL SIGINT
USER postgres
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["postgres"]
