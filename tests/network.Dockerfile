# Build the test runner from the release candidate. Keep test tools out of production.
FROM golang:1.26-bookworm AS checks
WORKDIR /src
COPY manager/ ./
RUN go test ./... && go test -c -o /diagnostics.test ./internal/diagnostics

FROM ikev2:verify
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
WORKDIR /check
COPY --from=checks /diagnostics.test /check/diagnostics.test
COPY tests/ ./tests/
RUN mkdir scripts && ln -s /usr/local/lib/ikev2 scripts/lib
ENV IKE_DIAG_TEST_BIN=/check/diagnostics.test
HEALTHCHECK NONE
CMD ["bash","tests/ike-network.sh"]
