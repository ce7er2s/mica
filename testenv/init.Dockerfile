FROM alpine:3.20.10
RUN apk add --no-cache openssh-keygen
COPY scripts/gen-runtime.sh /usr/local/bin/gen-runtime.sh
COPY config/ssh_config /usr/local/share/testenv/ssh_config
COPY config/pi/auth-config.yaml /usr/local/share/testenv/auth-config.yaml
RUN chmod +x /usr/local/bin/gen-runtime.sh
ENTRYPOINT ["/usr/local/bin/gen-runtime.sh"]
