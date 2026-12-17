# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| `main`  | ✅ latest |

VERDAX-TIP is a self-hosted, single-tenant application. Only the latest
`main` branch receives security fixes — pull the latest changes and rebuild
to stay current.

## Reporting a Vulnerability

Please report security issues responsibly:

- **Preferred:** use GitHub's [private vulnerability reporting][pvr]
  (repository **Security** tab → *Report a vulnerability*).
- **Do not** open a public issue for anything you believe is exploitable.
- Include a description, reproduction steps, and the affected component
  (REST API, TAXII 2.1 endpoint, scheduler/connectors, frontend).

You can expect an initial response within a few days. Please keep any
proof-of-concept out of public channels until a fix is coordinated.

[pvr]: https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability

## Deployment Hardening Notes

- Change the default `POSTGRES_PASSWORD` (`tip_dev_password`) before
  exposing the stack beyond `localhost`.
- The TAXII 2.1 endpoint is open by default for local tooling — set
  `TAXII_API_KEY` in `.env` to require a bearer token.
- Never commit your `.env`; it holds your live OTX and NVD API keys.
- Do not attach real threat-intel data dumps or API keys to public issues.
