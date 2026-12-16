# ex_aws_auth

[![Hex.pm](https://img.shields.io/hexpm/v/ex_aws_auth)](https://hex.pm/packages/ex_aws_auth)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-purple)](https://hexdocs.pm/ex_aws_auth)
[![CI](https://github.com/neilberkman/ex_aws_auth/actions/workflows/elixir.yml/badge.svg)](https://github.com/neilberkman/ex_aws_auth/actions)

AWS Signature Version 4 and 4A signing library for Elixir. Small, focused, and easy to use.

## Features

- **Req Plugin**: Automatic request signing for the [Req](https://github.com/wojtekmach/req) HTTP client
- **Clean API**: Modern credential struct-based interface
- **Session Tokens**: Full support for temporary AWS credentials (STS)
- **Flexible Output**: Choose between list, map, or Req-compatible header formats
- **Smart Defaults**: Auto-detect service and region from AWS URLs
- **Presigned URLs**: Configurable expiration times (15 min default, up to 7 days)
- **SigV4a**: Asymmetric multi-region signing for headers and presigned URLs
- **Streaming Support**: Unsigned payloads, signed S3 chunks, and signed checksum trailers
- **Backward Compatible**: Maintains compatibility with the original `aws_auth` API

## Installation

Add `ex_aws_auth` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:ex_aws_auth, "~> 1.10"},
    {:req, "~> 0.7"}  # Optional, for Req plugin
  ]
end
```

## Quick Start

### With Req (Recommended)

The easiest way to use this library is with the Req plugin:

```elixir
# Load credentials from environment (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, etc.)
creds = AWSAuth.Credentials.from_env()

# Make authenticated requests
Req.new(url: "https://s3.amazonaws.com/my-bucket/file.txt")
|> AWSAuth.Req.attach(credentials: creds, service: "s3")
|> Req.get!()

# POST with body
Req.new(url: "https://bedrock-runtime.us-east-1.amazonaws.com/model/my-model/invoke")
|> AWSAuth.Req.attach(credentials: creds, service: "bedrock")
|> Req.post!(json: %{prompt: "Hello"})
```

### Manual Signing

For manual control over request signing:

```elixir
# Create credentials
creds = %AWSAuth.Credentials{
  access_key_id: "AKIAIOSFODNN7EXAMPLE",
  secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  region: "us-east-1"
}

# Sign a URL (for presigned URLs)
signed_url = AWSAuth.sign_url(
  creds,
  "GET",
  "https://s3.amazonaws.com/my-bucket/file.txt",
  "s3"
)

# Sign request headers (for API calls)
headers = AWSAuth.sign_authorization_header(
  creds,
  "POST",
  "https://bedrock-runtime.us-east-1.amazonaws.com/model/my-model/invoke",
  "bedrock",
  headers: %{"content-type" => "application/json"},
  payload: Jason.encode!(%{prompt: "Hello"})
)
```

## Credentials

### From Environment Variables

```elixir
# Reads AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_REGION
creds = AWSAuth.Credentials.from_env()
```

### Manual Creation

```elixir
creds = %AWSAuth.Credentials{
  access_key_id: "AKIAIOSFODNN7EXAMPLE",
  secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  session_token: "FwoGZXIvYXdzEBYa...",  # Optional, for STS temporary credentials
  region: "us-east-1"
}
```

### From Map or Keyword List

```elixir
creds = AWSAuth.Credentials.from_map(%{
  access_key_id: "...",
  secret_access_key: "...",
  region: "us-west-2"
})
```

## Advanced Usage

### Auto-Detection of Service and Region

Skip specifying service and region when using standard AWS URLs:

```elixir
creds = AWSAuth.Credentials.from_env()

# Service and region detected from URL
signed_url = AWSAuth.sign_url(
  creds,
  "GET",
  "https://s3.us-west-2.amazonaws.com/my-bucket/file.txt",
  nil  # nil = auto-detect
)

# Works with any AWS service
headers = AWSAuth.sign_authorization_header(
  creds,
  "POST",
  "https://bedrock-runtime.us-east-1.amazonaws.com/model/invoke",
  nil,
  payload: body
)
```

### Presigned URLs with Custom Expiration

Control how long presigned URLs remain valid:

```elixir
# Default: 15 minutes
signed_url = AWSAuth.sign_url(creds, "GET", url, "s3")

# Custom expiration: 1 hour
signed_url = AWSAuth.sign_url(creds, "GET", url, "s3", expires_in: 3600)

# Maximum: 7 days
signed_url = AWSAuth.sign_url(creds, "GET", url, "s3", expires_in: 604_800)
```

### Streaming Uploads (Unsigned Payload)

For large file uploads where the payload isn't known upfront:

```elixir
# Use :unsigned for streaming
headers = AWSAuth.sign_authorization_header(
  creds,
  "PUT",
  "https://s3.amazonaws.com/bucket/large-file.zip",
  "s3",
  payload: :unsigned
)
```

### Signature Version 4A

SigV4a uses an ECDSA P-256 key derived from the AWS credentials and signs a
region set rather than one region. This is useful for multi-region endpoints
such as S3 Multi-Region Access Points (`*.accesspoint.s3-global.amazonaws.com`).
Pass a comma-separated string, a list, or `"*"` as `:region_set`.

AWS currently defines access-key SigV4a as
[`AWS4-ECDSA-P256-SHA256`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-authentication-methods.html).
It is a classical P-256 signature, not a post-quantum algorithm, and a client
cannot substitute another signature algorithm without a new AWS protocol.
Ordinary SigV4 is separate: it uses `AWS4-HMAC-SHA256` and does not depend on
P-256. Choose SigV4 when the target endpoint supports it and multi-region
signing is not required; continue to use SigV4a where AWS requires it.

The signature version also applies to S3 streaming. SigV4a chunk and trailer
signatures inherit AWS's P-256 algorithm choice. Hybrid post-quantum TLS is an
independent transport-layer protection; enabling it does not change the
request-signing algorithm. AWS documents its current deployment status on its
[post-quantum cryptography page](https://aws.amazon.com/security/post-quantum-cryptography/).
For S3, CloudTrail management and data events expose the negotiated value as
`tlsDetails.keyExchange`; operators can verify `X25519MLKEM768` use and find
clients that still report a classical exchange. See AWS's
[S3 PQ-TLS visibility announcement](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-s3-post-quantum-tls-aws-cloudtrail/).
AWS's [`AWS4-X509-MLDSA` support for IAM Roles Anywhere](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-sign-process.html)
is a distinct, certificate-based authentication protocol and is not a drop-in
replacement for access-key SigV4a.

When `:region_set` is resolved for SigV4a (in both header and presigned URL
signing), precedence is:

1. Explicit `:region_set` option
2. Existing canonicalized `x-amz-region-set` header if present
3. `"*"` for S3 Multi-Region Access Point (`*.accesspoint.s3-global...`) hosts
4. Resolved region (explicit `:region`, URL region, or `credentials.region`),
   raising `ArgumentError` if none is available

Because a caller-supplied `x-amz-region-set` participates in the signature,
do not forward that header from an untrusted request. Set `:region_set`
explicitly when application configuration must override incoming headers.

```elixir
headers = AWSAuth.sign_authorization_header(
  creds,
  "GET",
  "https://example.amazonaws.com/resource",
  "service",
  signature_version: :sigv4a,
  region_set: ["us-east-1", "us-west-2"]
)

# S3 Multi-Region Access Point defaults to region_set: "*" even without a region on credentials
mrap_headers = AWSAuth.sign_authorization_header(
  creds,
  "GET",
  "https://mfzwi23gnjvgw.mrap.accesspoint.s3-global.amazonaws.com/object",
  "s3",
  signature_version: :sigv4a
)

signed_url = AWSAuth.sign_url(
  creds,
  "GET",
  "https://example.amazonaws.com/resource",
  "service",
  signature_version: :sigv4a,
  region_set: "*"
)
```

SigV4a signatures are DER-encoded ECDSA signatures and are intentionally
nondeterministic. Signing the same request more than once can produce different
signature bytes, while every valid result verifies against the same derived
public key.

The Req plugin accepts the same `:signature_version` and `:region_set` options.

### Signed S3 Chunked Uploads

`AWSAuth.S3Chunked` signs the initial S3 request and each `aws-chunked` payload
chunk. It supports both SigV4 and SigV4a and can append a signed S3 checksum
trailer. The returned body is lazy and has a precomputed `content-length`.

```elixir
signed =
  AWSAuth.S3Chunked.sign_request(
    creds,
    "PUT",
    "https://bucket.s3.us-east-1.amazonaws.com/large-file.zip",
    File.stream!(path, [], 64 * 1024),
    decoded_content_length: File.stat!(path).size,
    chunk_size: 64 * 1024
  )

Req.put!(signed.url, headers: signed.headers, body: signed.body)
```

To include a signed checksum trailer:

```elixir
signed =
  AWSAuth.S3Chunked.sign_request(
    creds,
    "PUT",
    url,
    body_stream,
    decoded_content_length: byte_count,
    trailers: %{"x-amz-checksum-sha256" => base64_checksum}
  )
```

For SigV4a streaming, also pass `signature_version: :sigv4a` and (unless using
an S3 Multi-Region Access Point, a caller `x-amz-region-set` header, or a
resolved region) a `:region_set`.

S3 requires every non-final chunk to be at least `8_192` bytes (8 KiB), while
the final data chunk and terminating `0`-byte chunk may be smaller.
`AWSAuth.S3Chunked` enforces `:chunk_size >= 8_192` by default; pass
`allow_small_chunks: true` when targeting S3-compatible services that accept
smaller non-final chunks.

Do not attach `AWSAuth.Req` to this request: `sign_request/5` signs the request
once with a fixed timestamp and owns the encoded body stream. Enabling Req
retries replays the same signature and `x-amz-date` on each attempt until the
server's clock-skew window closes; to sign each attempt with a fresh timestamp,
call `sign_request/5` again per attempt.

### Event Stream Signing (Bidirectional Streaming)

Some AWS APIs accept a stream of events from the client over a single
connection (e.g. Amazon Transcribe streaming, Bedrock bidirectional
streaming). Each event is signed individually, and the signatures form a
chain: the first event uses the seed signature from the initial request's
`Authorization` header, and each subsequent event uses the previous event's
signature.

```elixir
creds = AWSAuth.Credentials.from_env()

# `seed` is the Signature=... value from the initial request's Authorization header
{frame1, sig1} =
  AWSAuth.EventStream.sign_message(creds, "transcribe", seed, payload1, NaiveDateTime.utc_now())

{frame2, sig2} =
  AWSAuth.EventStream.sign_message(creds, "transcribe", sig1, payload2, NaiveDateTime.utc_now())

# `frame1` / `frame2` are wire-ready event stream messages; send them on the connection.
```

`sign_message/6` encodes the `:date` header, signs the event, and frames a
complete event stream message (prelude + CRCs + `:date` and
`:chunk-signature` headers + payload). For full control over the encoded
header bytes, use the low-level `AWSAuth.EventStream.sign_event/7`.

### Session Tokens (STS Temporary Credentials)

Full support for AWS Security Token Service temporary credentials:

```elixir
creds = %AWSAuth.Credentials{
  access_key_id: "ASIAIOSFODNN7EXAMPLE",  # Note: Starts with ASIA for temporary creds
  secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  session_token: "FwoGZXIvYXdzEBYaDHhBTEMPLESessionToken123",
  region: "us-east-1"
}

# Automatically includes X-Amz-Security-Token in signatures
Req.new(url: url)
|> AWSAuth.Req.attach(credentials: creds, service: "s3")
|> Req.get!()
```

### Header Format Options

Choose your preferred header format:

```elixir
# List of tuples (default, works with most HTTP clients)
headers = AWSAuth.sign_authorization_header(creds, method, url, service,
  return_format: :list
)
# => [{"authorization", "AWS4-HMAC-SHA256 ..."}, {"x-amz-date", "..."}]

# Map (convenient for merging)
headers = AWSAuth.sign_authorization_header(creds, method, url, service,
  return_format: :map
)
# => %{"authorization" => "AWS4-HMAC-SHA256 ...", "x-amz-date" => "..."}

# Req format (for use with Req)
headers = AWSAuth.sign_authorization_header(creds, method, url, service,
  return_format: :req
)
# => %{"authorization" => ["AWS4-HMAC-SHA256 ..."], "x-amz-date" => ["..."]}
```

### Advanced Options

Fine-tune signing behavior for edge cases:

```elixir
# Exclude specific headers from signing
headers = AWSAuth.sign_authorization_header(creds, "POST", url, "service",
  unsigned_headers: ["user-agent", "accept-encoding"]
)

# Override URI path escaping (`uri_escape_path: false` is already the default for S3-family services)
signed_url = AWSAuth.sign_url(creds, "GET", url, "s3",
  uri_escape_path: false
)

# Omit content checksum header (rare)
headers = AWSAuth.sign_authorization_header(creds, "POST", url, "service",
  apply_checksum_header: false
)

# Override region from credentials
signed_url = AWSAuth.sign_url(creds, "GET", url, "s3",
  region: "eu-west-1"
)
```

### Signing and Req Caveats

- **S3 paths and fragments**: For S3-family services, the URL path is signed as
  given (not percent-encoded once), so pass the path already percent-encoded.
  A hand-built `%URI{}` carrying a fragment (or a literal `#` in `:path`) is
  signed without the fragment.
- **Cross-region redirects with explicit `:region`**: With `AWSAuth.Req` and
  `redirect_trusted: true`, an explicit `:region` option wins over the redirect
  destination's region when re-signing, causing signature verification to fail
  at the destination server. Leave `:region` unset when cross-region redirects
  should adopt the target URL's region.
- **Signed `AWSAuth.S3Chunked` requests and retries**: `sign_request/5` signs
  the request once; enabling Req retries replays the same signature until the
  server's clock-skew window closes.
- **Inspecting and logging signed `Req` requests**: A signed `%Req.Request{}`
  prints `x-amz-security-token` (and `x-amz-s3session-token`) in full when
  inspected because `Req` redacts only `authorization`. `Req` also logs
  redirect `Location` URLs at `:debug` level by default; set
  `redirect_log_level: false` when following redirects that may carry presigned
  query parameters.

## Legacy API (Backward Compatibility)

The original `aws_auth` API is still supported for backward compatibility:

```elixir
# Old-style URL signing (still works)
signed_url = AWSAuth.sign_url(
  "AKIAIOSFODNN7EXAMPLE",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "GET",
  "https://examplebucket.s3.amazonaws.com/test.txt",
  "us-east-1",
  "s3"
)

# Old-style header signing (still works)
auth_header = AWSAuth.sign_authorization_header(
  "AKIAIOSFODNN7EXAMPLE",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "PUT",
  "https://examplebucket.s3.amazonaws.com/test.txt",
  "us-east-1",
  "s3",
  %{"x-amz-storage-class" => "REDUCED_REDUNDANCY"},
  "file contents"
)
```

**Note:** While the legacy API is fully supported, we recommend using the new Credentials-based API or Req plugin for new projects.

## Why `ex_aws_auth`?

The original `aws_auth` package was created by [**Bryan Joseph**](https://github.com/bryanjos). Unfortunately, it is no longer actively maintained and has become incompatible with modern versions of Erlang/OTP.

[**Rodrigo Zampieri Castilho**](https://github.com/rzcastilho) forked it and brought it up to date for OTP 27, but his fork cannot be included as a dependency in packages published on Hex.

This package, `ex_aws_auth`, is published on Hex to make this essential AWS signing functionality available to the broader Elixir community, with modern improvements and active maintenance.

Full credit and thanks go to Bryan Joseph for creating the original library and Rodrigo Zampieri Castilho for maintaining compatibility with modern OTP versions.

## Documentation

Full documentation is available on [HexDocs](https://hexdocs.pm/ex_aws_auth).

## License

Apache License 2.0 - See LICENSE file for details.
