# Samba 4 AD DC / domain member image for the sharesift live lab (see README.md).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
# Optional: build behind an HTTPS-only proxy (docker build --network=host --build-arg APT_HTTPS_PROXY=http://127.0.0.1:3128 ...)
ARG APT_HTTPS_PROXY=""
COPY proxy-ca.crt* /tmp/
RUN if [ -n "$APT_HTTPS_PROXY" ]; then \
      sed -i 's#http://#https://#g' /etc/apt/sources.list.d/ubuntu.sources && \
      printf 'Acquire::https::Proxy "%s";\n' "$APT_HTTPS_PROXY" > /etc/apt/apt.conf.d/99proxy && \
      { [ -f /tmp/proxy-ca.crt ] && printf 'Acquire::https::CAInfo "/tmp/proxy-ca.crt";\n' >> /etc/apt/apt.conf.d/99proxy || true; }; \
    fi && \
    apt-get update && apt-get install -y --no-install-recommends \
      samba samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind libnss-winbind libpam-winbind \
      krb5-user ldb-tools smbclient dnsutils python3-samba procps iproute2 ca-certificates && \
    rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99proxy /tmp/proxy-ca.crt
COPY entry.sh /entry.sh
COPY seed.sh /seed.sh
COPY member.sh /member.sh
RUN chmod +x /entry.sh /seed.sh /member.sh
CMD ["/entry.sh"]
