FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS manager-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY manager/go.mod manager/go.sum ./
RUN go mod download
COPY manager/ ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /ikev2-manager .

FROM debian:12-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    strongswan \
    strongswan-swanctl \
    libcharon-extra-plugins \
    libcharon-extauth-plugins \
    libstrongswan-extra-plugins \
    libstrongswan-standard-plugins \
    pptpd \
    ppp \
    iproute2 \
    iputils-ping \
    iptables \
    nftables \
    ca-certificates \
    procps \
    kmod \
    openssl \
    util-linux \
    && rm -rf /var/lib/apt/lists/*

FROM runtime AS strongswan-build
WORKDIR /build
COPY config/vici-preferred-ip.patch ./
# Debian enables mediation, which changes the layout of charon's IKE_SA interface.
RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && source_package="$(dpkg-query -W -f='${source:Package}=${source:Version}' strongswan-charon)" \
    && apt-get install -y --no-install-recommends build-essential dpkg-dev pkg-config patch \
    && apt-get source "$source_package" \
    && cd strongswan-* \
    && patch -p1 --fuzz=0 < ../vici-preferred-ip.patch \
    && ./configure --sysconfdir=/etc --disable-defaults --enable-ikev1 --enable-ikev2 \
          --enable-mediation --enable-ext-auth --enable-vici \
    && make -C src/libcharon/plugins/ext_auth \
    && make -C src/libcharon/plugins/vici libstrongswan-vici.la \
    && cp src/libcharon/plugins/ext_auth/.libs/libstrongswan-ext-auth.so \
          src/libcharon/plugins/vici/.libs/libstrongswan-vici.so /

FROM runtime

COPY config/strongswan.conf /etc/strongswan.conf
COPY config/pptp-radius.dictionary /etc/ppp/radius/dictionary
COPY --from=manager-build /ikev2-manager /usr/local/bin/ikev2-manager
COPY --from=strongswan-build /libstrongswan-ext-auth.so /libstrongswan-vici.so /usr/lib/ipsec/plugins/
COPY scripts/start.sh /start.sh
COPY scripts/lib/ /usr/local/lib/ikev2/
COPY tests/strongswan-config.sh /tmp/ikev2-test-strongswan-config.sh

RUN chmod +x /start.sh \
    && bash -n /start.sh \
    && for module in /usr/local/lib/ikev2/*.sh; do bash -n "$module" || exit 1; done \
    && test -f /usr/lib/ipsec/plugins/libstrongswan-eap-mschapv2.so \
    && test -f /usr/lib/ipsec/plugins/libstrongswan-ext-auth.so \
    && test -f /usr/lib/ipsec/plugins/libstrongswan-counters.so \
    && test -f /usr/lib/ipsec/plugins/libstrongswan-farp.so \
    && test -f /usr/lib/ipsec/plugins/libstrongswan-openssl.so \
    && test -f /usr/lib/ipsec/plugins/libstrongswan-gcm.so \
    && command -v pptpd >/dev/null \
    && command -v pppd >/dev/null \
    && test -f /etc/ppp/radius/dictionary \
    && test -n "$(find /usr/lib/pppd -name radius.so 2>/dev/null)" \
    && bash /tmp/ikev2-test-strongswan-config.sh \
    && rm /tmp/ikev2-test-strongswan-config.sh /etc/swanctl/swanctl.conf

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD test -f /run/ikev2.ready && timeout 3 swanctl --stats >/dev/null 2>&1 || exit 1

CMD ["/start.sh"]
