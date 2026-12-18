# Runtime image for the tamiz CLI. GoReleaser copies the prebuilt binary for
# the target platform into the build context.
FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/tamiz /usr/local/bin/tamiz
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/tamiz"]
