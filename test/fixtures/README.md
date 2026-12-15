# Signing fixture provenance

`sigv4a_vectors.json` is a compact transcription of fixtures from
[`awslabs/aws-c-auth`](https://github.com/awslabs/aws-c-auth) at commit
`fb4ec3c199bacbb7872853eb4c574dd2de9267a2`, licensed under Apache-2.0.
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
The source paths are `tests/aws-signing-test-suite/v4a`,
`tests/key_derivation_tests.c`, and `tests/test_chunked_signing.c`.

The selected signing-suite cases cover a basic request, query ordering and
encoding, UTF-8, session credentials, repeated and trimmed headers, whitespace
normalization, relative-path normalization, unreserved characters, POST
payloads, and form encoding. The JSON also retains the upstream key-derivation
constants. The focused S3 chunk/trailer-chain constants are transcribed in
`test/aws_s3_chunked_test.exs` from the named upstream source.

This is a reviewed transcription, not a generated mirror of the full upstream
suite. When refreshing it, record the new upstream commit here and in the JSON,
then compare every selected case with the named source files before updating
expected output.

The SigV4 and SigV4a `get-header-value-tab` cases come from
[`smithy-lang/smithy-rs` at `e2ee73da1d`](https://github.com/smithy-lang/smithy-rs/commit/e2ee73da1d).
The upstream vectors were generated with the aws-c-auth signing test suite.
The eight query ordering cases come from
[`aws/aws-sdk-go-v2` at `715cdf0fe4`](https://github.com/aws/aws-sdk-go-v2/commit/715cdf0fe4).
