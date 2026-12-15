## Unreleased

### Behavior change

- Before, Req honored `payload: :unsigned` on non-HTTPS URLs for both in-memory
  and streamed bodies, and the authorization-header API accepted the unsigned
  marker. After, Req hashes and signs in-memory bodies on those URLs even with
  that option, rejects streams it cannot rewind, and the authorization-header
  API requires the body in place of `:unsigned`. The signer replaces a stale
  `UNSIGNED-PAYLOAD` checksum header with the body hash when adding checksums.
  Use HTTPS to retain unsigned uploads. See
  [botocore payload signing](https://github.com/boto/botocore/commit/93b6a9e480)
  and [AWS SDK for Java, Use HTTPS endpoints](https://github.com/aws/aws-sdk-java-v2/blob/d393f16676/docs/BestPractices.md#use-https-endpoints).

- Before, SigV4 and SigV4a signed `baggage`, `traceparent`, and `tracestate`
  when present. After, both signers exclude these headers from the signature
  and keep them in outgoing requests.
  See [botocore's default unsigned headers](https://github.com/boto/botocore/commit/a3f0421189).

- Before, endpoint detection missed European Sovereign Cloud hosts and accepted
  `eusc-` Regions under the commercial AWS DNS suffix. After, endpoint detection
  recognizes `amazonaws.eu` and `api.amazonwebservices.eu` for `eusc-` Regions and
  rejects a mismatch between the Region and the partition suffix.
  See [botocore's AWS partition DNS data](https://github.com/boto/botocore/blob/a6d782aa7e/botocore/data/partitions.json).

### Changed

- The optional Mint requirement is now `>= 1.12.1 and < 2.0.0` (was
  `>= 1.12.0`). Mint 1.12.0
  raised a `MatchError` on every HTTPS connection that used the default trust
  store when the operating system's store held a certificate OTP cannot decode
  as a plain certificate, as the macOS System keychain can; 1.12.1 leaves such
  certificates out of the trust anchors.

### Documentation

- Update the S3 authentication references following the June 2026 move to the
  S3 Developer Guide.
  [Authorization header](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-auth-using-authorization-header.html),
  [Query parameters](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-query-string-auth.html).

## [1.9.1] - 2026-12-14

### Security

- Declares optional `mint >= 1.12.0 and < 2.0.0` for applications using the
  Req integration. Mint 1.12.0 fixes
  EEF-CVE-2026-144982, where a trust store holding a server's own end-entity
  certificate let the holder of that certificate's key pass for any hostname,
  and five client resource-exhaustion advisories (EEF-CVE-2026-134902, -140329,
  -142018, -143856, -144881).

### Documentation

- Clarified that AWS currently fixes access-key SigV4a, including SigV4a S3
  chunk and trailer signing, to ECDSA P-256; distinguished it from SigV4's
  HMAC-SHA256 and from hybrid post-quantum TLS and IAM Roles Anywhere ML-DSA;
  documented S3 CloudTrail's `tlsDetails.keyExchange` as an operational check
  for hybrid TLS adoption.

---

## [1.9.0] - 2026-12-10

### Added

- `AWSAuth.S3Chunked.sign_request/5` accepts `auth_scheme: :s3express_session`
  and `s3express_session: true`, sending and signing the session token as
  `x-amz-s3session-token` instead of `x-amz-security-token`.

### Behavior change

- Header values (including session-token headers and S3 chunked trailers)
  containing any C0 control byte other than HTAB (`0x09`) or containing DEL
  (`0x7F`) now raise `ArgumentError` naming the header without echoing the
  value across every signing path, while SP and HTAB runs continue to fold to a
  single space per RFC 9110 and AWS SigV4 canonicalization (before: CR, LF, FF,
  and VT were folded to a single space and signed, and NUL, DEL, and other C0
  control bytes were signed unchanged; after: any C0 control byte other than
  HTAB and DEL raises `ArgumentError` naming the header).
- Passing a non-`%AWSAuth.Credentials{}` value (such as a plain map or keyword
  list) to `AWSAuth.sign_authorization_header/4,5`, `AWSAuth.sign_url/4,5`,
  `AWSAuth.S3Chunked.sign_request/4,5`, `AWSAuth.EventStream.sign_event/6,7`, or
  `AWSAuth.EventStream.sign_message/5,6` now raises `ArgumentError` with a fixed
  message instead of `FunctionClauseError` (before: `FunctionClauseError`
  formatted the raw argument map in the stack trace, exposing
  `secret_access_key` and `session_token`; after: `ArgumentError` names
  `%AWSAuth.Credentials{}` without inspecting the argument).
- Signing now validates bytes in `region`, `service`, and `access_key_id` across
  header signing, query presigning, S3 chunked signing, and event-stream signing:
  each must be printable ASCII (`0x21..0x7E`) without `"/"` or `","`
  (before: any binary was accepted and copied into the
  `Authorization` header or credential scope; after: `ArgumentError` is raised
  naming the field without echoing the value).
- `mix.exs` now declares `elixir: "~> 1.17"` (before: the package declared
  Elixir 1.15 and later; after: it declares Elixir 1.17 and later). Elixir 1.15
  and 1.16 run only on Erlang/OTP 26 or earlier, which has an unfixed erts
  advisory (CVE-2026-128875), and CI no longer tests them.

### Security

- S3 endpoint recognition (used by
  `AWSAuth.Req` for `redirect_trusted: true`) now anchors every pattern to the
  full hostname and matches only documented S3 endpoint forms (virtual-hosted
  and path-style regional, legacy global, dualstack, FIPS, access points,
  control, Multi-Region Access Points, transfer acceleration, S3 Express zonal
  and regional control, S3 Outposts, and S3 Object Lambda across supported AWS
  partition suffixes). Non-S3 hosts containing an `s3` or `s3express-` label
  (such as ELB, RDS, or S3 static website hostnames) are no longer classified
  as S3 endpoints or re-signed on redirects.
- Option validation in `AWSAuth.Req.attach/2`, `AWSAuth.S3Chunked.sign_request/5`,
  and `AWSAuth.S3Chunked.encoded_content_length/5` now uses a shared validator
  that raises `ArgumentError` naming only unknown or duplicated keys rather than
  printing the option list (which could contain map or keyword-list credentials
  or SSE-C key headers). `AWSAuth.Req.attach/2` converts `:credentials` to
  `%AWSAuth.Credentials{}` before validating options, and unsupported
  credentials or non-binary `session_token` values raise `ArgumentError` with a
  fixed message instead of echoing the value.
- `%AWSAuth.S3Chunked{}` now implements `Inspect` and redacts values for
  `authorization`, `x-amz-security-token`, `x-amz-s3session-token`,
  `x-amz-server-side-encryption-customer-key*`, and
  `x-amz-copy-source-server-side-encryption-customer-key*` headers.
- Document Erlang/OTP 27.3.4.21, 28.5.0.10, and 29.2 as the minimum recommended
  runtime releases, update CI pins accordingly, and drop OTP 26 from the CI
  matrix. These OTP releases fix CVE-2026-129343, CVE-2026-130425,
  CVE-2026-123639, CVE-2026-128875, and CVE-2026-133565.

### Documentation

- Correction to the 1.7.0 release notes: two undocumented behavior changes
  shipped in 1.7.0:
  - Under default SigV4, `AWSAuth.Req` removes a caller-supplied
    `x-amz-region-set` header instead of signing and forwarding it (1.6.0 signed
    and forwarded it).
  - Under SigV4, `AWSAuth.sign_url` drops a caller-supplied `X-Amz-Region-Set`
    query parameter (case-insensitively) from the input URL (1.6.0 kept and
    signed it).

---

## [1.8.0] - 2026-12-05

### Added

- SigV4a region-set resolution now follows explicit `:region_set`, a
  caller-supplied `x-amz-region-set`, the `"*"` default for S3 Multi-Region
  Access Point hosts, then an explicitly or implicitly resolved region.
- S3 Multi-Region Access Point recognition covers the commercial, China,
  dual-stack, and `api.aws` DNS suffixes without accepting suffix lookalikes.
- Independent `aws-c-auth` vectors cover SigV4a key derivation, header and
  query signing, and chained S3 chunk/trailer signing.

### Changed

- `AWSAuth.S3Chunked` enforces S3's 8-KiB minimum for non-final chunks by
  default. `allow_small_chunks: true` retains compatibility with non-AWS S3
  implementations that accept smaller chunks; final data and zero-length
  chunks remain valid at any size.
- S3 chunk-size lines use lowercase hexadecimal, matching AWS SDK output.
- SigV4a no longer invents a `us-east-1` region set when no region is
  available. Non-MRAP callers must supply `:region_set`, a valid region-set
  header, or a region from the option, endpoint, or credentials.

### Compatibility

- Existing SigV4 signatures and credential scopes are unchanged. Under
  SigV4a, a caller-provided `x-amz-region-set` is now signed and honored;
  applications forwarding untrusted headers should set `:region_set`
  explicitly so configuration wins.
- S3 chunked signing now raises when a configured non-final `:chunk_size` is
  below 8 KiB; non-AWS compatible services can retain the earlier behavior
  with `allow_small_chunks: true`.
- SigV4a signing now raises when a non-MRAP request has no explicit, endpoint,
  credential, or header-derived region set instead of falling back to
  `us-east-1`.

### Security

- Required SigV4/SigV4a headers (`host`, `x-amz-date`, and for SigV4a
  `x-amz-region-set`) cannot be excluded through `:unsigned_headers`.
- MRAP detection now requires valid DNS labels, preventing malformed
  caller-overridden host values from selecting the global `"*"` region set.

### Fixed

- Region-set lists now require binary entries and reject embedded commas,
  whitespace, and control bytes with a bounded `ArgumentError`.
- `AWSAuth.Req` rejects a non-string explicit SigV4a `:region` consistently
  instead of treating `false` as though the option were absent.

---

## [1.7.0] - 2026-12-03

### Added

- SigV4a (`AWS4-ECDSA-P256-SHA256`) header and presigned-URL signing, including
  AWS-compatible P-256 key derivation, region sets, and Req plugin options.
- `AWSAuth.S3Chunked` for lazy, fixed-length S3 `aws-chunked` uploads with
  chained SigV4 or SigV4a payload signatures and optional signed checksum
  trailers.

---

## [1.6.0] - 2026-11-10

### Breaking

- The optional `req` dependency now requires `~> 0.7` (was `~> 0.5`). Req before 0.7.0 does not re-run request steps when it follows a redirect, so on those versions the plugin neither re-signed nor stripped signing headers on a redirect: `x-amz-security-token` and the other generated headers were forwarded to the redirect target, and same-origin redirects carried a stale signature.
- Req plugin: `redirect_trusted: true` re-signs a cross-origin redirect only when the destination is an `https` endpoint of the same AWS service (for example an S3 region redirect). A trusted redirect to any other host, including hosts under `amazonaws.com` that are not that service's API (EC2 public DNS, S3 website endpoints) and hosts `AWSAuth` cannot map to a service (API Gateway, OpenSearch domains, Lambda function URLs, S3-compatible servers), or to plain `http`, is now stripped of signing headers like an untrusted one.
- Req plugin: streaming a request body over plain `http` raises unless `payload: :unsigned` is passed to `attach/2`. Over `https` a streamed body is still signed as `UNSIGNED-PAYLOAD` automatically.

### Security

- Signing raises `ArgumentError` when the access key ID or secret access key is `nil` or empty, instead of returning a signature computed with an empty key. `AWSAuth.EventStream` checks only the secret, which is all event signing uses.
- Signing raises `ArgumentError` for a URL without a host (for example one passed without a scheme) or with a scheme other than `http`, `https`, `ws` or `wss`.
- Header names that are not RFC 7230 tokens (containing CR, LF, spaces, `:` and so on) raise `ArgumentError`.
- Presigned URLs drop every case variant of the SigV4 query parameters (`x-amz-expires`, `X-AMZ-SIGNATURE`, ...) found in the input URL, and are built from host and port so userinfo in the input URL is not carried over.
- `AWSAuth.EventStream.encode_string_header/2` and `encode_byte_array_header/2` raise when the value is over 32767 bytes or the name is empty or over 255 bytes; previously the length prefix wrapped and the excess bytes were framed as further headers. Header names and string values must be valid UTF-8, and `encode_message/2` raises when the headers exceed 128 KiB or the payload exceeds 24 MiB.
- Req plugin: a cross-origin redirect that is not re-signed also strips every caller-supplied `x-amz-*` header (for example SSE-C keys).

### Fixed

- The library compiles in a project that does not have the optional `req` dependency; `AWSAuth.Req` is only defined when Req is available.
- The signed `host` and the host in presigned URLs are lowercased, as botocore does; a URL with an uppercase hostname previously signed a `host` value that differs from what HTTP clients send.
- S3 static website hostnames (`<bucket>.s3-website-<region>.amazonaws.com`) are no longer detected as S3 API endpoints.
- `AWSAuth.EventStream` converts a non-UTC `DateTime` to UTC before signing; previously the signed timestamp used the local wall time while the `:date` header carried the true instant.

---

## [1.5.0] - 2026-10-21

### Fixed

- S3-family requests (`s3`, `s3-outposts`, `s3-object-lambda`, `s3express`) sign the wire path verbatim and presign with `UNSIGNED-PAYLOAD` (with `auth_scheme: :s3express_session` opt-in for S3 Express `CreateSession` credentials using `x-amz-s3session-token` / `X-Amz-S3session-Token`); previously the path was percent-encoded a second time, so any key with a space, `+`, `(`, `=`, `@` or non-ASCII byte produced `SignatureDoesNotMatch` under default options.
- Canonical headers are sorted by name, not by `name:value`.
- Header names are case-folded before generated headers are added; `Host` no longer produces `SignedHeaders=host;host`.
- Host header includes a non-default port and brackets IPv6 literals; presigned URLs for LocalStack/MinIO on a port now verify.
- Non-S3 paths are normalized (`remove_dot_segments`, empty segments collapsed) before encoding.
- Header values collapse all whitespace, not only spaces.
- `sign_url/5` honors `:unsigned_headers`.
- Unsigned headers (now defaulting to botocore's full `SIGNED_HEADERS_BLACKLIST`, including `user-agent`, `expect`, hop-by-hop headers, and `x-amzn-trace-id`) are excluded from signing but kept in the returned headers and in Req requests.
- Req plugin: `host` is regenerated on re-sign and across origin changes; streaming bodies sign as `UNSIGNED-PAYLOAD`; multi-valued headers are comma-joined in order (preserving repeated values) instead of truncated; untrusted cross-origin redirects are not re-signed and unconditionally strip credential headers and `host`.
- Service detection uses botocore's endpoint-prefix, endpoint-rules, and partition tables (96 unique prefixes, including China endpoint aliases), handles S3 FIPS/dual-stack/access-point/outposts/express endpoint variants, strips `-fips` per label, supports `.api.aws` and uppercase hostnames, and preserves mixed-case signing names (`IoTSecuredTunneling`, `IngestionService`).

### Changed

- Region precedence is explicit option, then URL, then `credentials.region`, then `us-east-1`. Previously `credentials.region` beat the URL.
- Service names are preserved in their given case rather than lowercased so mixed-case AWS signing names (`IoTSecuredTunneling`, `IngestionService`) sign with a valid credential scope.
- Returned header names are lowercase.
- `credentials` structs redact the secret key and session token in `inspect/1`.
- `attach/2` rejects unknown options.

---

## [1.4.2] - 2026-09-03

### Fixed

- Run Req signing after its built-in URL, query, body encoding, and compression steps.
- Replace prior SigV4 headers when Req re-signs a retried request.
- Encode canonical URI paths and query parameters according to AWS SigV4 rules.
- Preserve and sort duplicate query parameters when signing requests.
- Detect virtual-hosted, dotted-bucket, dual-stack, China, and legacy regional S3 endpoints.
- Validate presigned URL expirations while continuing to accept integer strings from configuration.

---

## [1.4.1] - 2026-06-15

### Added

- Request-side helpers that complete the event-stream support added in 1.4.0:
  - `AWSAuth.EventStream.encode_string_header/2` — type-7 string header encoder
    (for application headers like `:content-type`/`:event-type`/`:message-type`).
  - `:streaming_events` payload option for `sign_authorization_header/5`, which
    seeds an event-stream request with
    `x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-EVENTS`.

---

## [1.4.0] - 2026-06-15

### Added

- **Event stream signing for bidirectional streaming APIs** (`AWSAuth.EventStream`)
  - `sign_message/6` signs an event and returns a wire-ready event stream frame
    (prelude + CRCs + `:date`/`:chunk-signature` headers + payload), plus the
    signature to chain into the next event
  - `sign_event/7` low-level signer matching the canonical
    `AWS4-HMAC-SHA256-PAYLOAD` algorithm
  - Helpers for encoding event stream headers and framing messages
  - Used by APIs such as Amazon Transcribe streaming and Bedrock bidirectional
    streaming

### Changed

- **Minimum Elixir is now `~> 1.15`** (was `~> 1.14`). The optional `req`
  dependency pulls in `finch`, which dropped Elixir 1.14 support as of 0.22.
- Updated dependencies to latest and pruned stale unused lockfile entries
  inherited from the original `aws_auth`.
- CI now tests Elixir 1.20 / OTP 29 as the primary target.

---

## [1.3.1] - 2025-01-18

### Changed

- Updated Elixir to 1.19.2 and Erlang to 28.1.1
- Updated ex_doc to 0.39.1
- Updated CI test matrix to use latest tooling versions

---

## [1.3.0] - 2025-01-17

### Added

- **Service and region auto-detection from AWS URLs**
  - Pass `nil` as service to automatically detect from URL (e.g., `https://s3.us-west-2.amazonaws.com`)
  - Region is auto-detected from URL if not provided in credentials or options
  - Supports standard AWS service patterns (service.region.amazonaws.com)

- **Presigned URL expiration control**
  - `:expires_in` option for customizing presigned URL validity period
  - Default: 900 seconds (15 minutes), maximum: 604800 seconds (7 days)
  - Changed default expiration from 86400 (24 hours) to 900 (15 minutes) to match AWS SDK conventions

- **Unsigned payload support for streaming**
  - `:unsigned` atom can now be passed as `payload` parameter
  - Useful for large file uploads where content isn't known upfront
  - Automatically sets payload to "UNSIGNED-PAYLOAD" in signature

- **Advanced signing options**
  - `:unsigned_headers` - Exclude specific headers from signing (e.g., `["user-agent"]`)
  - `:uri_escape_path` - Control URI path escaping (default: `true`)
  - `:apply_checksum_header` - Control inclusion of `x-amz-content-sha256` header (default: `true`)

### Changed

- **Breaking**: Default presigned URL expiration reduced from 24 hours to 15 minutes
  - This aligns with AWS SDK defaults and security best practices
  - Explicitly set `:expires_in` if you need longer expiration times
- Internal header filtering now accepts a custom unsigned-headers list
- Internal canonical-request building now supports URI path escaping control
- All legacy API signatures remain fully backward compatible with new optional parameters

---

## [1.2.0] - 2025-01-17

### Added

- `AWSAuth.Credentials` struct for cleaner credential management
  - `from_env/0` to load credentials from environment variables
  - `from_map/1` to create from maps or keyword lists
- Credential struct overloads for simpler signing
  - `sign_url(credentials, method, url, service, opts)`
  - `sign_authorization_header(credentials, method, url, service, headers, payload, opts)`
- `return_format` option for flexible header formats
  - `:list` (default) - Returns list of tuples `[{header, value}]`
  - `:map` - Returns map `%{header => value}`
  - `:req` - Returns Req-compatible format `%{header => [value]}`
- `AWSAuth.Req` plugin module for seamless Req integration
  - Automatically signs Req requests with AWS Signature V4
  - Handles header format conversion transparently
  - Supports all credential types (long-term, STS temp credentials)
- Optional Req and Jason dependencies for plugin support

### Changed

- Timestamp parameter now optional in credential struct APIs (defaults to current time)
- All new APIs maintain 100% backward compatibility with existing function signatures

### Migration Guide (1.2.0)

```elixir
# Positional API (still supported)
AWSAuth.sign_authorization_header(
  access_key,
  secret_key,
  "POST",
  url,
  "us-east-1",
  "bedrock",
  headers,
  body,
  NaiveDateTime.utc_now(),
  session_token
)

# Credential struct API
creds = AWSAuth.Credentials.from_env()
AWSAuth.sign_authorization_header(creds, "POST", url, "bedrock", headers: headers, payload: body)

# Req plugin
Req.new(url: url, method: :post, body: body)
|> AWSAuth.Req.attach(credentials: creds, service: "bedrock")
|> Req.request()
```

---

## [1.1.0] - 2025-01-17

### Added

- Session token support for temporary AWS credentials (STS AssumeRole)
  - New optional `session_token` parameter for `sign_url/10` and `sign_authorization_header/10`
  - Automatically adds `X-Amz-Security-Token` header for authorization header signing
  - Automatically adds `X-Amz-Security-Token` query parameter for URL signing
- Header filtering to remove unsignable headers (`x-amzn-trace-id`)
  - Prevents AWS infrastructure trace headers from breaking signatures
- Header value normalization
  - Collapses multiple consecutive spaces to single space per AWS Sig V4 spec
- Query parameter validation
  - Rejects list keys/values with clear error messages

### Changed

- Headers are now filtered and normalized before signing in all signing methods
- Query parameters are validated before canonical request generation

---

## [1.0.1] - 2025-01-16

### Changed

- Updated to Elixir 1.19.0 and OTP 28.1 in CI/CD pipeline
- Updated .tool-versions to Elixir 1.19.0/OTP 28.1

---

## [1.0.0] - 2025-01-15

### Initial Release

This is a fork of the original `aws_auth` package by Bryan Joseph, incorporating OTP 27 compatibility fixes from Rodrigo Zampieri Castilho's fork. Published as `ex_aws_auth` to make this maintained version available on Hex.

### Changed

- Updated minimum Elixir requirement to ~> 1.14
- Modernized all dependencies (ex_doc ~> 0.34, credo ~> 1.7, excoveralls ~> 0.18)
- Migrated from deprecated Mix.Config to import Config

### Added

- Quokka ~> 2.11 formatter plugin for code quality
- dialyxir ~> 1.4 for static analysis
- Comprehensive .formatter.exs configuration

---

## Historical Changelog (from original `aws_auth` package)

## [0.6.1]

### Fixed

- Correctly handle NaiveDateTimes with ms precision (thanks to [@radar](https://github.com/radar))

## [0.6.0]

### Changed

- Requires Elixir 1.3 or higher

### Fixed

- Removed timex dependency and using Elixir's built in datetime functions (thanks to [@radar](https://github.com/radar))

## [0.5.1]

### Fixed

- Use Timex.DateTime.now, rather than Timex.DateTime.today (thanks to [@radar](https://github.com/radar))

## [0.5.0]

### Fixed

- `x-amz-date` using Date instead of DateTime (thanks to [@radar](https://github.com/radar))

### Changed

- Dependency updates (thanks to [@radar](https://github.com/radar))

## [0.4.0]

### Fixed

- Signing works for more than just S3 from @kenta-aktsk

### Changed

- headers params for `sign_url` and `sign_authorization_header` now expects a map instead of a Dict
