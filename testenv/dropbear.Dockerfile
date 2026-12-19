FROM alpine:3.20.10
RUN apk add --no-cache dropbear \
    && rm -f /bin/tar /usr/bin/tar /usr/local/bin/tar
COPY targets/dropbear-entrypoint.sh /usr/local/bin/dropbear-entrypoint.sh
RUN chmod +x /usr/local/bin/dropbear-entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/dropbear-entrypoint.sh"]
