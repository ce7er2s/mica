FROM alpine:3.20.10
RUN apk add --no-cache socat
ENTRYPOINT ["socat"]
