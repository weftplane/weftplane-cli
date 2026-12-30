FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETPLATFORM
COPY --chmod=0755 ${TARGETPLATFORM}/wftctl /usr/local/bin/wftctl

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/wftctl"]
