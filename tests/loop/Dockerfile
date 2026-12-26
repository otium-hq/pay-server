# Register side of the no-hardware loop: emvpt's terminalsimulator reading through pcscd from vsmartcard-vpcd,
# whose listener (35963) the card side, pay-client's launcher, connects to.
# Build with emvpt's source as the "emvpt" build context, see run.sh.
FROM rust:1-slim-trixie AS builder
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libpcsclite-dev libssl-dev
COPY --from=emvpt emvpt /src/emvpt
COPY --from=emvpt terminalsimulator /src/terminalsimulator
WORKDIR /src/terminalsimulator
# Reason: no --locked, emvpt keeps Cargo.lock out of git and its build context
RUN cargo build --release --features online-authorisation

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends pcscd vsmartcard-vpcd libssl3t64 \
    && rm -rf /var/lib/apt/lists/*
# Reason: same layout as the source tree, settings_pay_server.yaml points at ../emvpt/src/config relative to the cwd
COPY --from=emvpt emvpt/src/config /emvpt/emvpt/src/config
COPY --from=emvpt terminalsimulator/config /emvpt/terminalsimulator/config
COPY settings_pay_server.yaml /emvpt/terminalsimulator/config/
COPY --from=builder /src/terminalsimulator/target/release/terminalsimulator /usr/local/bin/
COPY tap /usr/local/bin/
WORKDIR /emvpt/terminalsimulator
EXPOSE 35963
# Reason: no polkit daemon in the container, so pcscd would refuse every client
CMD ["pcscd", "--foreground", "--disable-polkit"]
