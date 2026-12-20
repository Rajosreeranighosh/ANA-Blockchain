# Security Policy

ANA is experimental software. It is not suitable for real funds, production custody, or a public mainnet.

## Reporting vulnerabilities

Do not publish an exploitable vulnerability before maintainers have had a reasonable opportunity to investigate and coordinate a fix. Use GitHub's private vulnerability reporting feature when enabled; otherwise contact the repository owner privately through a verified channel. Do not include seed phrases, private keys, or real user funds in reports.

## Security status

- No independent security audit has been completed.
- The current prototype is not a complete consensus implementation.
- The development RandomX seed is not a production seed schedule.
- The proposed post-quantum cryptography migration is not yet implemented.
- CI passing is not evidence that the protocol is secure.

## Release gate

No mainnet or real-value deployment until consensus, wallet/key management, networking, supply enforcement, recovery, and cryptographic implementations have been independently reviewed and tested.
