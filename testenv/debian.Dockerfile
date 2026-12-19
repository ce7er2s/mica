FROM debian:bookworm-20261218-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server sudo bash tar gzip zstd passwd \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
COPY targets/entrypoint.sh /usr/local/bin/target-entrypoint.sh
RUN chmod +x /usr/local/bin/target-entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/target-entrypoint.sh"]
