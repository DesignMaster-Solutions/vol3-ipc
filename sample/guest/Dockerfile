# Guest userland (x86_64), built with --platform linux/amd64 and exported as an initramfs.
FROM alpine:3.20 AS build
RUN apk add --no-cache build-base linux-headers
COPY ipc_demo.c /src/
RUN gcc -O1 -static -Wall -Wextra -Werror -o /src/ipc_demo /src/ipc_demo.c

FROM alpine:3.20
RUN apk add --no-cache util-linux-misc
COPY --from=build /src/ipc_demo /usr/local/bin/ipc_demo
# One name per role, so each process has its own comm.
RUN cd /usr/local/bin && for n in shm msg sem mq ns2; do ln -s ipc_demo ipc-$n; done
COPY ipc-truth /usr/local/bin/ipc-truth
COPY init /init
