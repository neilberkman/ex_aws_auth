# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities **privately**. Do not open a public
issue, pull request, or discussion for a suspected security problem.

Use GitHub's private vulnerability reporting for this repository:
https://github.com/neilberkman/ex_aws_auth/security/advisories/new

(From the repository's **Security** tab, choose **Report a vulnerability**.)

Reports are acknowledged as quickly as possible, and you will be kept informed
while the issue is investigated and a fix is prepared. Please allow a
reasonable period for a fix to ship before any public disclosure.

For coordinated disclosure and CVE assignment across the Erlang/Elixir
ecosystem, you may also contact the Erlang Ecosystem Foundation's CNA at
cna@erlef.org.

## Supported Versions

Security fixes are applied to the latest release on
[Hex](https://hex.pm/packages/ex_aws_auth). Please upgrade to the latest version before
reporting an issue.

## Erlang/OTP Runtime

Run applications using `ex_aws_auth` on Erlang/OTP **27.3.4.21**, **28.5.0.10**,
or **29.2** or later. OTP 26 receives no security patches and has no fix for
CVE-2026-128875.

`ex_aws_auth` performs request signing via `:crypto` and makes no direct
`:public_key`, `:ssl`, or network calls, but applications sending signed
requests over TLS use the OTP runtime's `ssl`, `public_key`, and TCP stack. The
December 2026 OTP releases fix:

- **CVE-2026-129343 / GHSA-c27v-55x7-wfvf** (critical): `public_key`
  `pkix_path_validation` intersects permitted name-constraint subtrees wrongly,
  allowing a leaf certificate to carry a `dNSName`, `URI`, or `rfc822Name` not
  permitted by a subordinate CA.
- **CVE-2026-130425 / GHSA-89j7-9chq-5cc9**: `public_key` reads the signature
  algorithm of a certificate, CRL, or OCSP response from the outer unsigned
  `signatureAlgorithm` field without checking it against the signed field or
  issuer key (EdDSA, ML-DSA, and SLH-DSA issuers).
- **CVE-2026-123639 / GHSA-2h93-86rm-vw2c**: `ssl` performs quadratic signature
  verifications on unordered or extra peer certificates before a trust decision.
- **CVE-2026-128875 / GHSA-2vvw-vjfq-f59r**: `inet_drv` heap buffer overflow in
  TCP packet parsing with `{read_ahead, false}` and `asn1`, `line`, or `http`
  packet modes (unfixed on OTP 26).
- **CVE-2026-133565 / GHSA-jg9p-6p65-g6mj**: `{packet, 4}` length wrap exposing
  VM memory when `packet_size` is near `UINT_MAX`.
