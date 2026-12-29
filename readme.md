# Pay Server ⚡

![](https://img.shields.io/gitlab/pipeline-status/otium-hq/pay-server?branch=main&logo=gitlab)
![](https://gitlab.com/otium-hq/pay-server/badges/main/coverage.svg)
![](https://img.shields.io/badge/3.14.3-gray?logo=python)
![](https://img.shields.io/badge/ty_checked-gray?logo=astral)
![](https://img.shields.io/badge/0.10.9-gray?logo=uv)
![](https://img.shields.io/badge/0.116.1-gray?logo=fastapi)

> The issuer for pay-client's cards: card setup, single-use key replenish, and the tap check (ARQC in, ARC and 91 out).

## Diagrams

### Card setup and key replenish

```mermaid
sequenceDiagram
    participant pay_client
    participant pay_server
    participant cards

    pay_client ->> pay_client: make wrap + sign keys in the TEE
    pay_client ->> pay_server: POST /cards (owner token, wrap_key, sign_key, attestation chains)
    pay_server ->> pay_server: verify both chains against Google's attestation roots
    pay_server ->> cards: store the card, bound to both keys
    pay_server -->> pay_client: 201 pan, psn, expiry (403 if attestation fails)
    pay_client ->> pay_server: POST /cards/{pan}/keys (X-Otium-Timestamp, X-Otium-Signature)
    pay_server ->> pay_server: signature by sign_key, within 5 min, not replayed, card not revoked
    pay_server -->> pay_client: up to 5 single-use keys, wrapped to wrap_key
```

### Tap

```mermaid
sequenceDiagram
    participant terminal
    participant pay_client
    participant pay_server
    participant cards

    terminal ->> pay_client: SELECT PPSE, GPO (PDOL data)
    pay_client ->> pay_client: 9F26 = HMAC by the ATC's single-use key
    pay_client -->> terminal: 9F26, 9F27, 9F36 (ATC), 9F10
    terminal ->> pay_server: POST /authorisations (register token, pan, psn, dol, card)
    pay_server ->> cards: card, spent ATCs, limits
    pay_server ->> pay_server: check 9F26, ATC unspent, not revoked, currency, limits
    pay_server ->> cards: mark the ATC spent
    pay_server -->> terminal: arc "00" + 91 (ARPC + CSU), or a decline arc ("05", "62")
```

