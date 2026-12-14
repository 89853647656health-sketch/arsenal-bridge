# Security Policy

## Project status
ARSENAL-BRIDGE is in early development and is not suitable for production use or exposure to untrusted workloads. No security certification or guarantee is implied.

## Reporting a vulnerability
Do not publish exploitable vulnerability details in public issues. Use GitHub's private vulnerability reporting feature when enabled. If unavailable, contact maintainers through the private method listed on the repository security page.

Include the affected commit or version, prerequisites, impact, and a minimal reproduction that does not access third-party data. Never include credentials, personal data, or live exploit payloads targeting systems you do not own.

## Security engineering requirements
Changes affecting execution, authorization, networking, secrets, parsing, or isolation require threat-model review, positive and negative tests, explicit resource bounds, secret-handling review, and documented residual risks.
