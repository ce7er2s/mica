FROM rockylinux:9.9.20261112-minimal
RUN microdnf install -y openssh-server sudo tar gzip shadow-utils passwd \
    && microdnf clean all \
    && rm -f /etc/ssh/ssh_host_*
COPY targets/entrypoint.sh /usr/local/bin/target-entrypoint.sh
RUN chmod +x /usr/local/bin/target-entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/target-entrypoint.sh"]
