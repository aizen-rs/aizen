# The build context contains the native Linux release binaries under linux/.
FROM gcr.io/distroless/cc-debian12:nonroot
ARG TARGETARCH
COPY --chmod=0755 linux/${TARGETARCH}/aizen /usr/local/bin/aizen
ENTRYPOINT ["/usr/local/bin/aizen"]
