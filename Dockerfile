# auth's cloud copy (ORD-1174): romaine-auth built for Linux, as anvil's C image is built (Ammon in
# the image's build stage), from the world's list of what each of auth's uses is built at.
#
# The build is warm by construction: it asks the house store for each step, and auth's c-test-linux
# job has already put there the Linux objects of auth and its uses at the same sources, under the
# same name (ix/auth) and profile (debug). A release profile would be compiled cold every time,
# since nothing builds the world's uses for a Linux release, so the image runs the debug build the
# tests ran against. That is the program's build, not the tests': Ammon compiles a program with no
# sanitizer in either profile (src/plan.c, program_cfg), and debug differs from release only in
# -O0 against -O2. The sanitizers are the tests' alone, and --no-tests builds none.
FROM artifacts.home.romaine.life/dockerhub/library/debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS build
# trixie-slim has no CA roots, so apt can't check the mirror's TLS until ca-certificates is in: the
# roots come from the pinned alpine image first, as anvil's image does. libc6-dev and
# libgcc-14-dev: the C library's headers, and the crt files and libgcc, that the pinned LLVM
# compiles and links against.
COPY --from=artifacts.home.romaine.life/dockerhub/library/alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN sed -i 's#https\?://deb.debian.org/#https://artifacts.home.romaine.life/debian/#' /etc/apt/sources.list.d/debian.sources \
 && apt-get -o Acquire::https::CAInfo=/etc/ssl/certs/ca-certificates.crt update \
 && apt-get -o Acquire::https::CAInfo=/etc/ssl/certs/ca-certificates.crt install -y --no-install-recommends ca-certificates curl git unzip libc6-dev libgcc-14-dev \
 && rm -rf /var/lib/apt/lists/*
# The world's list at its main (ix/ix release/): the version of each component auth uses, the
# outside libraries' pins, and the Ammon the world builds with. Read with the job's Forgejo sign-in
# (the forgejo-git secret), as anvil's image reads Ammon.
RUN --mount=type=secret,id=forgejo-git,target=/root/.gitconfig \
    git init -q /ix && git -C /ix fetch -q --depth 1 https://forgejo.romaine.life/ix/ix.git main \
 && git -C /ix checkout -q FETCH_HEAD
# That Ammon's Linux release, checked against the pin; its home, and the house store it asks
# (read only: an image build writes nothing there). Then the toolchain Ammon pins, and the outside
# code the list pins.
RUN set -e; pin() { awk -v f="$1" '$1=="linux" && $2==f {print $3}' /ix/release/ammon.pin; }; \
    cd /tmp && curl -fsSL -o ammon.zip "$(pin url)" && echo "$(pin sha256)  ammon.zip" | sha256sum -c - \
 && unzip -q ammon.zip && install -m 0755 "$(pin name)/ammon" /usr/local/bin/ammon && rm -rf ammon.zip "$(pin name)" \
 && mkdir -p /etc/ammon /var/cache/ammon && printf '/var/cache/ammon\n' > /etc/ammon/home \
 && printf 'http://cluster.home.romaine.life:7341\n' > /etc/ammon/store \
 && ammon toolchain && ammon outside /ix/release/outside.pin
WORKDIR /src
COPY uses prefix links ./
COPY include ./include
COPY gen ./gen
COPY src ./src
COPY test ./test
# Auth's uses from the world's registry (Forgejo's packages), signed in with the job's token.
RUN --mount=type=secret,id=FORGEJO_PACKAGES_TOKEN,env=AMMON_REGISTRY_TOKEN \
    ammon . --name ix/auth --components /ix/release/components --outside /ix/release/outside.pin \
      --profile debug --no-tests \
 && cp out/debug/bin/ix.auth /romaine-auth

FROM artifacts.home.romaine.life/dockerhub/library/debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
# The CA roots for its calls out (Entra ID, Key Vault, the sign-in providers), and nothing else.
COPY --from=artifacts.home.romaine.life/dockerhub/library/alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /romaine-auth /usr/local/bin/romaine-auth
# Not root: the pod's volume (the store) and the mounted key are given to this user.
USER 10001:10001
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/romaine-auth"]
CMD ["serve", "--config", "/etc/auth/config.json"]
