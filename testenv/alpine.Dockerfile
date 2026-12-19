FROM alpine:3.20.10
RUN apk add --no-cache openssh-server sudo
COPY targets/entrypoint.sh /usr/local/bin/target-entrypoint.sh
RUN chmod +x /usr/local/bin/target-entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/target-entrypoint.sh"]
