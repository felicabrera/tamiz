# libmodsecurity 3 and nginx with the ModSecurity-nginx connector, built from
# source. Serves TAMIZ_SLOTS server blocks, each with its own rule set written
# by the harness under /tamiz/run/modsec3/slot-<n>/.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE} AS build
ARG MODSEC3_VERSION
ARG MODSEC3_SHA256
ARG MODSEC_NGINX_VERSION
ARG MODSEC_NGINX_SHA256
ARG NGINX_VERSION
ARG NGINX_SHA256
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl build-essential autoconf automake libtool \
      pkg-config libpcre2-dev libxml2-dev libyajl-dev libcurl4-openssl-dev zlib1g-dev libmaxminddb-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL -o modsecurity.tar.gz \
      "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v${MODSEC3_VERSION}/modsecurity-v${MODSEC3_VERSION}.tar.gz" \
 && echo "${MODSEC3_SHA256}  modsecurity.tar.gz" | sha256sum -c - \
 && mkdir modsecurity && tar xzf modsecurity.tar.gz -C modsecurity --strip-components=1 \
 && curl -fsSL -o connector.tar.gz \
      "https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/download/v${MODSEC_NGINX_VERSION}/ModSecurity-nginx-v${MODSEC_NGINX_VERSION}.tar.gz" \
 && echo "${MODSEC_NGINX_SHA256}  connector.tar.gz" | sha256sum -c - \
 && mkdir connector && tar xzf connector.tar.gz -C connector --strip-components=1 \
 && curl -fsSL -o nginx.tar.gz "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
 && echo "${NGINX_SHA256}  nginx.tar.gz" | sha256sum -c - \
 && mkdir nginx && tar xzf nginx.tar.gz -C nginx --strip-components=1
WORKDIR /src/modsecurity
RUN ./configure --prefix=/usr/local/modsecurity --with-pcre2 --with-yajl --with-libxml --with-curl \
      --without-lua --with-maxmind --without-geoip --without-lmdb --without-ssdeep \
 && make -j"$(nproc)" \
 && make install \
 && rm -f /usr/local/modsecurity/lib/*.a /usr/local/modsecurity/lib/*.la
WORKDIR /src/nginx
RUN MODSECURITY_INC=/usr/local/modsecurity/include MODSECURITY_LIB=/usr/local/modsecurity/lib \
    ./configure --prefix=/usr/local/nginx --with-compat --with-threads \
      --add-module=/src/connector \
 && make -j"$(nproc)" \
 && make install \
 && install -D -m 0644 /src/modsecurity/modsecurity.conf-recommended /usr/local/nginx/tamiz/modsecurity.conf-recommended \
 && install -D -m 0644 /src/modsecurity/unicode.mapping /usr/local/nginx/tamiz/unicode.mapping

ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
ARG MODSEC3_VERSION
ARG MODSEC_NGINX_VERSION
ARG NGINX_VERSION
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcre2-8-0 libxml2 libyajl2 libcurl4t64 zlib1g libmaxminddb0 procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --no-create-home --shell /usr/sbin/nologin nginx
COPY --from=build /usr/local/modsecurity /usr/local/modsecurity
COPY --from=build /usr/local/nginx /usr/local/nginx
COPY nginx.conf /usr/local/nginx/conf/nginx.conf
COPY entrypoint.sh /usr/local/bin/tamiz-entrypoint
COPY check.sh /usr/local/bin/tamiz-check
COPY reload.sh /usr/local/bin/tamiz-reload
COPY base-conf.sed /etc/tamiz/base-conf.sed
RUN chmod 0755 /usr/local/bin/tamiz-* \
 && ln -s /usr/local/nginx/sbin/nginx /usr/local/bin/nginx \
 && mkdir -p /etc/tamiz \
 && cp /usr/local/nginx/tamiz/* /etc/tamiz/ \
 && sed -f /etc/tamiz/base-conf.sed /etc/tamiz/modsecurity.conf-recommended > /etc/tamiz/base.conf \
 && printf 'modsecurity=%s\nconnector=%s\nnginx=%s\n' "${MODSEC3_VERSION}" "${MODSEC_NGINX_VERSION}" "${NGINX_VERSION}" > /etc/tamiz/engine-version
ENV LD_LIBRARY_PATH=/usr/local/modsecurity/lib
EXPOSE 80
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/local/bin/tamiz-entrypoint"]
