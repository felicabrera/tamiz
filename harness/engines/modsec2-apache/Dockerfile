# ModSecurity 2 built from source on Apache httpd (Rocky Linux 9), mirroring a
# common production setup. Serves TAMIZ_SLOTS virtual hosts, each with its own
# rule set written by the harness under /tamiz/run/modsec2/slot-<n>/.
ARG ROCKY_IMAGE
FROM ${ROCKY_IMAGE} AS build
ARG MODSEC2_VERSION
ARG MODSEC2_SHA256
RUN dnf -y install dnf-plugins-core \
 && dnf config-manager --set-enabled crb \
 && dnf -y install gcc make file redhat-rpm-config httpd-devel apr-devel apr-util-devel \
      pcre2-devel libxml2-devel yajl-devel libcurl-devel \
 && dnf clean all
WORKDIR /src
RUN curl -fsSL -o modsecurity.tar.gz \
      "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v${MODSEC2_VERSION}/modsecurity-v${MODSEC2_VERSION}.tar.gz" \
 && echo "${MODSEC2_SHA256}  modsecurity.tar.gz" | sha256sum -c - \
 && tar xzf modsecurity.tar.gz --strip-components=1
RUN ./configure --with-apxs=/usr/bin/apxs --with-pcre2 --with-yajl --with-libxml --with-curl \
      --without-lua --disable-mlogc \
 && make -j"$(nproc)" \
 && install -D -m 0755 apache2/.libs/mod_security2.so /out/mod_security2.so \
 && install -D -m 0644 modsecurity.conf-recommended /out/modsecurity.conf-recommended \
 && install -D -m 0644 unicode.mapping /out/unicode.mapping

ARG ROCKY_IMAGE
FROM ${ROCKY_IMAGE}
ARG MODSEC2_VERSION
RUN dnf -y install dnf-plugins-core \
 && dnf config-manager --set-enabled crb \
 && dnf -y install httpd pcre2 libxml2 yajl procps-ng \
 && dnf clean all \
 && rm -f /etc/httpd/conf.d/welcome.conf /etc/httpd/conf.d/userdir.conf /etc/httpd/conf.d/autoindex.conf
COPY --from=build /out/mod_security2.so /usr/lib64/httpd/modules/mod_security2.so
COPY --from=build /out/modsecurity.conf-recommended /etc/tamiz/modsecurity.conf-recommended
COPY --from=build /out/unicode.mapping /etc/tamiz/unicode.mapping
COPY tamiz.conf /etc/httpd/conf.d/00-tamiz.conf
COPY entrypoint.sh /usr/local/bin/tamiz-entrypoint
COPY check.sh /usr/local/bin/tamiz-check
COPY reload.sh /usr/local/bin/tamiz-reload
COPY base-conf.sed /etc/tamiz/base-conf.sed
RUN chmod 0755 /usr/local/bin/tamiz-* \
 && sed -f /etc/tamiz/base-conf.sed /etc/tamiz/modsecurity.conf-recommended > /etc/tamiz/base.conf \
 && echo "modsecurity=${MODSEC2_VERSION}" > /etc/tamiz/engine-version \
 && httpd -v | sed -n 's/^Server version: Apache\//httpd=/p' | cut -d' ' -f1 >> /etc/tamiz/engine-version
EXPOSE 80
STOPSIGNAL SIGWINCH
ENTRYPOINT ["/usr/local/bin/tamiz-entrypoint"]
