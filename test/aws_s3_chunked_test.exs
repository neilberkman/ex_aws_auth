defmodule AWSAuth.S3ChunkedTest do
  use ExUnit.Case, async: true

  alias AWSAuth.Credentials
  alias AWSAuth.S3Chunked
  alias AWSAuth.Signature
  alias AWSAuth.SignatureV4a
  alias AWSAuth.Utils

  @credentials %Credentials{
    access_key_id: "AKIAIOSFODNN7EXAMPLE",
    secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    region: "us-east-1"
  }
  @credentials_no_region %{@credentials | region: nil}
  @timestamp ~N[2013-05-24 00:00:00]
  @url "https://s3.amazonaws.com/examplebucket/chunkObject.txt"
  @mrap_url "https://mfzwi23gnjvgw.mrap.accesspoint.s3-global.amazonaws.com/examplebucket/chunkObject.txt"
  @empty_sha256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

  # Independent AWS CRT constants from awslabs/aws-c-auth/tests/test_chunked_signing.c
  @crt_chunked_pub_key Base.decode16!(
                         "04" <>
                           "18b7d04643359f6ec270dcbab8dce6d169d66ddc9778c75cfb08dfdb701637ab" <>
                           "fa36b35e4fe67e3112261d2e17a956ef85b06e44712d2850bcd3c2161e9993f2",
                         case: :mixed
                       )
  @crt_chunk1_sha256 "bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a"
  @crt_chunk2_sha256 "2edc986847e209b4016e141a6dc8716d3207350f416969382d431539bf292e4a"
  @crt_sigv4_final_chunk_sig "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9"
  @crt_trailer_canonical_hash "83d8f190334fb741bc8daf73c891689d320bd8017756bc730c540021ed48001f"
  @crt_sigv4_trailer_sig "df5735bd9f3295cd9386572292562fefc93ba94e80a0a1ddcbd652c4e0a75e6c"

  test "matches the AWS S3 docs and aws-c-auth SigV4 signed streaming example" do
    body = :binary.copy("a", 65 * 1024)

    signed =
      S3Chunked.sign_request(@credentials, "PUT", @url, body,
        timestamp: @timestamp,
        chunk_size: 64 * 1024,
        headers: %{"x-amz-storage-class" => "REDUCED_REDUNDANCY"}
      )

    assert signed.content_length == 66_824
    assert signed.decoded_content_length == 66_560
    assert signed.headers["content-length"] == "66824"
    assert signed.headers["x-amz-decoded-content-length"] == "66560"
    assert signed.headers["x-amz-content-sha256"] == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"

    assert signed.headers["authorization"] =~
             "Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9"

    wire = signed.body |> Enum.to_list() |> IO.iodata_to_binary()

    expected =
      "10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n" <>
        :binary.copy("a", 64 * 1024) <>
        "\r\n" <>
        "400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n" <>
        :binary.copy("a", 1024) <>
        "\r\n" <>
        "0;chunk-signature=#{@crt_sigv4_final_chunk_sig}\r\n\r\n"

    assert wire == expected
    assert byte_size(wire) == signed.content_length
  end

  test "matches aws-c-auth SigV4 trailing header signing constant and full S3 checksum trailer chain" do
    # Cross-check independent aws-c-auth test_chunked_signing.c trailer signature vector
    crt_canonical_trailers = "first:1st\nsecond:2nd\nthird:3rd\n"
    assert Utils.hash_sha256(crt_canonical_trailers) == @crt_trailer_canonical_hash

    crt_signing_key =
      Signature.stream_signing_material(
        :sigv4,
        @credentials.access_key_id,
        @credentials.secret_access_key,
        "20130524",
        "us-east-1",
        "s3"
      )

    crt_trailer_sts =
      Enum.join(
        [
          Signature.trailer_algorithm(:sigv4),
          "20130524T000000Z",
          "20130524/us-east-1/s3/aws4_request",
          @crt_sigv4_final_chunk_sig,
          @crt_trailer_canonical_hash
        ],
        "\n"
      )

    assert Signature.stream_signature(:sigv4, crt_signing_key, crt_trailer_sts) ==
             @crt_sigv4_trailer_sig

    # End-to-end S3 checksum trailer upload matching independent HMAC-SHA256 chain
    signed =
      S3Chunked.sign_request(@credentials, "PUT", @url, :binary.copy("a", 65 * 1024),
        timestamp: @timestamp,
        chunk_size: 64 * 1024,
        headers: %{"x-amz-storage-class" => "REDUCED_REDUNDANCY"},
        trailers: %{"x-amz-checksum-crc32c" => "sOO8/Q=="}
      )

    assert signed.content_length == 66_946
    assert signed.headers["x-amz-trailer"] == "x-amz-checksum-crc32c"
    assert signed.headers["x-amz-content-sha256"] == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"

    assert signed.headers["authorization"] =~
             "SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;" <>
               "x-amz-date;x-amz-decoded-content-length;x-amz-storage-class;x-amz-trailer"

    assert signed.headers["authorization"] =~
             "Signature=4ee8080240a7fe90e91706fcff6113242cb3aba3fd9a80c564b139bb29f39db3"

    wire = signed.body |> Enum.to_list() |> IO.iodata_to_binary()

    assert wire =~
             "10000;chunk-signature=2220eb187526a800d346e0cb021c0cc8087ed2c74b2b4984ec761ee8cc578b8e\r\n"

    assert wire =~
             "400;chunk-signature=0542a83b9bf5556f7bd3d75a3fd6d81ed86979929cf2895ae8b5af2b33d4d839\r\n"

    assert String.ends_with?(
             wire,
             "0;chunk-signature=9079449209b899d0a1dd4a7996f3ce3488c9c201dfd64e7f6b82408bc8eba701\r\n" <>
               "x-amz-checksum-crc32c:sOO8/Q==\r\n" <>
               "x-amz-trailer-signature:77973366fe6cc7c388054d9d5b261e31c5090f681f43dda0e2abec98e9c02f72\r\n\r\n"
           )

    assert byte_size(wire) == signed.content_length
  end

  test "independently recomputes S3Chunked trailer string-to-sign, signature, and wire framing" do
    access_key = "AKIDEXAMPLE"
    secret_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

    creds = %Credentials{
      access_key_id: access_key,
      secret_access_key: secret_key,
      region: "us-east-1"
    }

    timestamp = ~N[2015-08-30 12:36:00]
    amz_date = "20150830T123600Z"
    date = "20150830"
    region = "us-east-1"
    service = "s3"
    scope = date <> "/" <> region <> "/" <> service <> "/aws4_request"

    chunk1 = :binary.copy("a", 8_192)
    chunk2 = :binary.copy("b", 808)
    body = chunk1 <> chunk2

    crc32c_val = "sOO8/Q=="
    sha256_val = Base.encode64(:crypto.hash(:sha256, body))

    # Pass trailers in reverse alphabetical order to verify canonical sorting.
    signed =
      S3Chunked.sign_request(
        creds,
        "PUT",
        "https://bucket.s3.us-east-1.amazonaws.com/object.bin",
        body,
        timestamp: timestamp,
        chunk_size: 8_192,
        trailers: [
          {"x-amz-checksum-sha256", sha256_val},
          {"x-amz-checksum-crc32c", crc32c_val}
        ]
      )

    # Derive the SigV4 signing key directly with :crypto.mac.
    k_date = :crypto.mac(:hmac, :sha256, "AWS4" <> secret_key, date)
    k_region = :crypto.mac(:hmac, :sha256, k_date, region)
    k_service = :crypto.mac(:hmac, :sha256, k_region, service)
    signing_key = :crypto.mac(:hmac, :sha256, k_service, "aws4_request")

    empty_sha256 = :crypto.hash(:sha256, "") |> Base.encode16(case: :lower)

    # Recompute the initial request seed signature.
    canonical_request =
      "PUT\n" <>
        "/object.bin\n" <>
        "\n" <>
        "content-encoding:aws-chunked\n" <>
        "content-length:" <>
        Integer.to_string(signed.content_length) <>
        "\n" <>
        "host:bucket.s3.us-east-1.amazonaws.com\n" <>
        "x-amz-content-sha256:STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER\n" <>
        "x-amz-date:" <>
        amz_date <>
        "\n" <>
        "x-amz-decoded-content-length:" <>
        Integer.to_string(byte_size(body)) <>
        "\n" <>
        "x-amz-trailer:x-amz-checksum-crc32c,x-amz-checksum-sha256\n" <>
        "\n" <>
        "content-encoding;content-length;host;x-amz-content-sha256;" <>
        "x-amz-date;x-amz-decoded-content-length;x-amz-trailer\n" <>
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"

    canonical_request_sha256 =
      :crypto.hash(:sha256, canonical_request) |> Base.encode16(case: :lower)

    seed_sts =
      "AWS4-HMAC-SHA256\n" <>
        amz_date <> "\n" <> scope <> "\n" <> canonical_request_sha256

    seed_sig =
      :crypto.mac(:hmac, :sha256, signing_key, seed_sts) |> Base.encode16(case: :lower)

    assert signed.headers["x-amz-trailer"] == "x-amz-checksum-crc32c,x-amz-checksum-sha256"
    assert signed.headers["x-amz-content-sha256"] == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"

    assert signed.headers["authorization"] ==
             "AWS4-HMAC-SHA256 Credential=" <>
               access_key <>
               "/" <>
               scope <>
               ",SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;" <>
               "x-amz-date;x-amz-decoded-content-length;x-amz-trailer,Signature=" <> seed_sig

    # Recompute chunk 1 (8192 bytes = 0x2000), chunk 2 (808 bytes = 0x328), and final 0-byte chunk.
    chunk1_sha256 = :crypto.hash(:sha256, chunk1) |> Base.encode16(case: :lower)

    chunk1_sts =
      "AWS4-HMAC-SHA256-PAYLOAD\n" <>
        amz_date <>
        "\n" <> scope <> "\n" <> seed_sig <> "\n" <> empty_sha256 <> "\n" <> chunk1_sha256

    chunk1_sig =
      :crypto.mac(:hmac, :sha256, signing_key, chunk1_sts) |> Base.encode16(case: :lower)

    chunk2_sha256 = :crypto.hash(:sha256, chunk2) |> Base.encode16(case: :lower)

    chunk2_sts =
      "AWS4-HMAC-SHA256-PAYLOAD\n" <>
        amz_date <>
        "\n" <> scope <> "\n" <> chunk1_sig <> "\n" <> empty_sha256 <> "\n" <> chunk2_sha256

    chunk2_sig =
      :crypto.mac(:hmac, :sha256, signing_key, chunk2_sts) |> Base.encode16(case: :lower)

    final_chunk_sts =
      "AWS4-HMAC-SHA256-PAYLOAD\n" <>
        amz_date <>
        "\n" <> scope <> "\n" <> chunk2_sig <> "\n" <> empty_sha256 <> "\n" <> empty_sha256

    final_chunk_sig =
      :crypto.mac(:hmac, :sha256, signing_key, final_chunk_sts) |> Base.encode16(case: :lower)

    # Recompute the trailer string-to-sign and signature per the AWS trailing-headers layout:
    # AWS4-HMAC-SHA256-TRAILER, amz_date, scope, previous signature, hex SHA-256 of canonical `name:value\n` block.
    canonical_trailers =
      "x-amz-checksum-crc32c:" <>
        crc32c_val <>
        "\n" <>
        "x-amz-checksum-sha256:" <> sha256_val <> "\n"

    canonical_trailers_sha256 =
      :crypto.hash(:sha256, canonical_trailers) |> Base.encode16(case: :lower)

    trailer_sts =
      "AWS4-HMAC-SHA256-TRAILER\n" <>
        amz_date <>
        "\n" <> scope <> "\n" <> final_chunk_sig <> "\n" <> canonical_trailers_sha256

    trailer_sig =
      :crypto.mac(:hmac, :sha256, signing_key, trailer_sts) |> Base.encode16(case: :lower)

    expected_final_and_trailers =
      "0;chunk-signature=" <>
        final_chunk_sig <>
        "\r\n" <>
        "x-amz-checksum-crc32c:" <>
        crc32c_val <>
        "\r\n" <>
        "x-amz-checksum-sha256:" <>
        sha256_val <>
        "\r\n" <>
        "x-amz-trailer-signature:" <> trailer_sig <> "\r\n\r\n"

    expected_wire =
      "2000;chunk-signature=" <>
        chunk1_sig <>
        "\r\n" <>
        chunk1 <>
        "\r\n" <>
        "328;chunk-signature=" <>
        chunk2_sig <>
        "\r\n" <>
        chunk2 <>
        "\r\n" <>
        expected_final_and_trailers

    wire = signed.body |> Enum.to_list() |> IO.iodata_to_binary()

    assert String.ends_with?(wire, expected_final_and_trailers)
    assert wire == expected_wire
    assert byte_size(wire) == signed.content_length
  end

  test "SigV4a chunked upload verifies against aws-c-auth constants and public key" do
    body = :binary.copy("a", 65 * 1024)

    signed =
      S3Chunked.sign_request(@credentials, "PUT", @url, body,
        timestamp: @timestamp,
        chunk_size: 64 * 1024,
        headers: %{"x-amz-storage-class" => "REDUCED_REDUNDANCY"},
        signature_version: :sigv4a,
        region_set: "us-east-1"
      )

    assert signed.headers["x-amz-region-set"] == "us-east-1"

    assert signed.headers["x-amz-content-sha256"] ==
             "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD"

    assert signed.headers["authorization"] =~
             "Credential=AKIAIOSFODNN7EXAMPLE/20130524/s3/aws4_request"

    request_signature = authorization_signature(signed.headers["authorization"])

    canonical_request =
      "PUT\n" <>
        "/examplebucket/chunkObject.txt\n" <>
        "\n" <>
        "content-encoding:aws-chunked\n" <>
        "content-length:#{signed.content_length}\n" <>
        "host:s3.amazonaws.com\n" <>
        "x-amz-content-sha256:STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD\n" <>
        "x-amz-date:20130524T000000Z\n" <>
        "x-amz-decoded-content-length:66560\n" <>
        "x-amz-region-set:us-east-1\n" <>
        "x-amz-storage-class:REDUCED_REDUNDANCY\n" <>
        "\n" <>
        "content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;" <>
        "x-amz-decoded-content-length;x-amz-region-set;x-amz-storage-class\n" <>
        "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD"

    request_sts =
      Utils.build_string_to_sign(
        canonical_request,
        "20130524T000000Z",
        "20130524/s3/aws4_request",
        "AWS4-ECDSA-P256-SHA256"
      )

    assert SignatureV4a.verify(@crt_chunked_pub_key, request_sts, request_signature)

    wire = signed.body |> Enum.to_list() |> IO.iodata_to_binary()
    assert byte_size(wire) == signed.content_length

    [chunk1_header, chunk1_body, chunk2_header, chunk2_body, final_header, "", ""] =
      String.split(wire, "\r\n")

    assert String.starts_with?(chunk1_header, "10000;chunk-signature=")
    assert byte_size(chunk1_body) == 64 * 1024
    assert String.starts_with?(chunk2_header, "400;chunk-signature=")
    assert byte_size(chunk2_body) == 1024
    assert String.starts_with?(final_header, "0;chunk-signature=")

    chunk1_sig = wire_sigv4a_signature(chunk1_header)
    chunk2_sig = wire_sigv4a_signature(chunk2_header)
    final_sig = wire_sigv4a_signature(final_header)

    assert_crt_sigv4a_chunk_sig(request_signature, @crt_chunk1_sha256, chunk1_sig)
    assert_crt_sigv4a_chunk_sig(chunk1_sig, @crt_chunk2_sha256, chunk2_sig)
    assert_crt_sigv4a_chunk_sig(chunk2_sig, @empty_sha256, final_sig)
  end

  test "SigV4a + trailer upload verifies full chain on MRAP host without credential region" do
    body = :binary.copy("a", 65 * 1024)

    signed =
      S3Chunked.sign_request(@credentials_no_region, "PUT", @mrap_url, body,
        timestamp: @timestamp,
        chunk_size: 64 * 1024,
        headers: %{"x-amz-storage-class" => "REDUCED_REDUNDANCY"},
        trailers: %{"x-amz-checksum-crc32c" => "sOO8/Q=="},
        signature_version: :sigv4a
      )

    assert signed.headers["x-amz-region-set"] == "*"

    assert signed.headers["x-amz-content-sha256"] ==
             "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER"

    assert signed.headers["x-amz-trailer"] == "x-amz-checksum-crc32c"

    request_signature = authorization_signature(signed.headers["authorization"])

    canonical_request =
      Utils.build_canonical_request(
        "PUT",
        "/examplebucket/chunkObject.txt",
        [],
        Map.delete(signed.headers, "authorization"),
        "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER",
        false
      )

    request_sts =
      Utils.build_string_to_sign(
        canonical_request,
        "20130524T000000Z",
        "20130524/s3/aws4_request",
        "AWS4-ECDSA-P256-SHA256"
      )

    assert SignatureV4a.verify(@crt_chunked_pub_key, request_sts, request_signature)

    wire = signed.body |> Enum.to_list() |> IO.iodata_to_binary()
    assert byte_size(wire) == signed.content_length

    [
      chunk1_header,
      _chunk1_body,
      chunk2_header,
      _chunk2_body,
      final_header,
      "x-amz-checksum-crc32c:sOO8/Q==",
      "x-amz-trailer-signature:" <> padded_trailer_sig,
      "",
      ""
    ] = String.split(wire, "\r\n")

    assert byte_size(padded_trailer_sig) == 144
    trailer_sig = String.trim_trailing(padded_trailer_sig, "*")

    chunk1_sig = wire_sigv4a_signature(chunk1_header)
    chunk2_sig = wire_sigv4a_signature(chunk2_header)
    final_sig = wire_sigv4a_signature(final_header)

    assert_crt_sigv4a_chunk_sig(request_signature, @crt_chunk1_sha256, chunk1_sig)
    assert_crt_sigv4a_chunk_sig(chunk1_sig, @crt_chunk2_sha256, chunk2_sig)
    assert_crt_sigv4a_chunk_sig(chunk2_sig, @empty_sha256, final_sig)

    trailer_sts =
      Enum.join(
        [
          "AWS4-ECDSA-P256-SHA256-TRAILER",
          "20130524T000000Z",
          "20130524/s3/aws4_request",
          final_sig,
          "1e376db7e1a34a8ef1c4bcee131a2d60a1cb62503747488624e10995f448d774"
        ],
        "\n"
      )

    assert SignatureV4a.verify(@crt_chunked_pub_key, trailer_sts, trailer_sig)
  end

  test "encodes chunk sizes whose hex contains a-f in lowercase for both SigV4 and SigV4a" do
    # 0x2abc = 10_940 (>= 8192); 0x1ef = 495 (legal final chunk)
    chunk_size = 0x2ABC
    final_size = 0x1EF
    chunk1_data = :binary.copy("a", chunk_size)
    chunk2_data = :binary.copy("b", final_size)
    body = chunk1_data <> chunk2_data

    # SigV4
    signed_v4 =
      S3Chunked.sign_request(@credentials, "PUT", @url, body,
        timestamp: @timestamp,
        chunk_size: chunk_size
      )

    wire_v4 = signed_v4.body |> Enum.to_list() |> IO.iodata_to_binary()
    assert byte_size(wire_v4) == signed_v4.content_length

    [v4_h1, ^chunk1_data, v4_h2, ^chunk2_data, v4_h0, "", ""] = String.split(wire_v4, "\r\n")
    assert String.starts_with?(v4_h1, "2abc;chunk-signature=")
    assert String.starts_with?(v4_h2, "1ef;chunk-signature=")
    assert String.starts_with?(v4_h0, "0;chunk-signature=")

    # SigV4a
    signed_v4a =
      S3Chunked.sign_request(@credentials, "PUT", @url, body,
        timestamp: @timestamp,
        chunk_size: chunk_size,
        signature_version: :sigv4a,
        region_set: "*"
      )

    wire_v4a = signed_v4a.body |> Enum.to_list() |> IO.iodata_to_binary()
    assert byte_size(wire_v4a) == signed_v4a.content_length

    [v4a_h1, ^chunk1_data, v4a_h2, ^chunk2_data, v4a_h0, "", ""] = String.split(wire_v4a, "\r\n")
    assert String.starts_with?(v4a_h1, "2abc;chunk-signature=")
    assert String.starts_with?(v4a_h2, "1ef;chunk-signature=")
    assert String.starts_with?(v4a_h0, "0;chunk-signature=")

    req_sig = authorization_signature(signed_v4a.headers["authorization"])
    sig1 = wire_sigv4a_signature(v4a_h1)
    sig2 = wire_sigv4a_signature(v4a_h2)
    sig0 = wire_sigv4a_signature(v4a_h0)

    assert_crt_sigv4a_chunk_sig(req_sig, Utils.hash_sha256(chunk1_data), sig1)
    assert_crt_sigv4a_chunk_sig(sig1, Utils.hash_sha256(chunk2_data), sig2)
    assert_crt_sigv4a_chunk_sig(sig2, @empty_sha256, sig0)
  end

  test "enforces S3 8192-byte minimum chunk size while keeping final chunks legal and offering opt-out" do
    # Rejects chunk_size < 8192 by default
    for small_size <- [1, 4, 4096, 8191] do
      assert_raise ArgumentError, ~r/at least 8192 bytes/, fn ->
        S3Chunked.sign_request(@credentials, "PUT", @url, :binary.copy("a", 16 * 1024),
          timestamp: @timestamp,
          chunk_size: small_size
        )
      end

      assert_raise ArgumentError, ~r/at least 8192 bytes/, fn ->
        S3Chunked.encoded_content_length(16 * 1024, small_size, :sigv4)
      end
    end

    # Exact 8192-byte minimum with 1-byte final chunk is legal
    min_signed =
      S3Chunked.sign_request(@credentials, "PUT", @url, :binary.copy("a", 8193),
        timestamp: @timestamp,
        chunk_size: 8192
      )

    min_wire = min_signed.body |> Enum.to_list() |> IO.iodata_to_binary()
    assert byte_size(min_wire) == min_signed.content_length
    [h1, b1, h2, b2, h0, "", ""] = String.split(min_wire, "\r\n")
    assert String.starts_with?(h1, "2000;chunk-signature=")
    assert byte_size(b1) == 8192
    assert String.starts_with?(h2, "1;chunk-signature=")
    assert b2 == "a"
    assert String.starts_with?(h0, "0;chunk-signature=")

    # Small single-chunk bodies and empty body remain legal with standard chunk_size (>= 8192)
    for {payload, expected_hex} <- [
          {"", nil},
          {"hello", "5"},
          {String.duplicate("x", 10), "a"},
          {:binary.copy("z", 8191), "1fff"}
        ] do
      signed =
        S3Chunked.sign_request(@credentials, "PUT", @url, payload,
          timestamp: @timestamp,
          chunk_size: 8192
        )

      wire = signed.body |> Enum.to_list() |> IO.iodata_to_binary()
      assert byte_size(wire) == signed.content_length

      if expected_hex do
        assert String.starts_with?(wire, "#{expected_hex};chunk-signature=")
      else
        assert String.starts_with?(wire, "0;chunk-signature=")
      end
    end

    # Explicit opt-out allows smaller chunk sizes for S3-compatible services
    opted_out =
      S3Chunked.sign_request(@credentials, "PUT", @url, "abcdefghij12",
        timestamp: @timestamp,
        chunk_size: 10,
        allow_small_chunks: true
      )

    opted_wire = opted_out.body |> Enum.to_list() |> IO.iodata_to_binary()
    assert byte_size(opted_wire) == opted_out.content_length

    assert opted_out.content_length ==
             S3Chunked.encoded_content_length(12, 10, :sigv4, %{}, allow_small_chunks: true)

    assert String.starts_with?(opted_wire, "a;chunk-signature=")

    # Non-positive chunk_size and non-boolean allow_small_chunks still raise
    assert_raise ArgumentError, ~r/positive integer/, fn ->
      S3Chunked.sign_request(@credentials, "PUT", @url, "abc",
        chunk_size: 0,
        allow_small_chunks: true
      )
    end

    assert_raise ArgumentError, ~r/:allow_small_chunks must be a boolean/, fn ->
      S3Chunked.sign_request(@credentials, "PUT", @url, "abc", allow_small_chunks: :yes)
    end
  end

  test "preserves caller-supplied x-amz-region-set header in SigV4a chunked signing" do
    signed =
      S3Chunked.sign_request(@credentials_no_region, "PUT", @mrap_url, "hello",
        timestamp: @timestamp,
        headers: %{"X-Amz-Region-Set" => "us-east-1, us-west-2"},
        signature_version: :sigv4a
      )

    assert signed.headers["x-amz-region-set"] == "us-east-1,us-west-2"
  end

  test "SigV4a chunked signing rejects a missing or invalid non-MRAP region" do
    assert_raise ArgumentError, ~r/could not determine a SigV4a region set/, fn ->
      S3Chunked.sign_request(
        @credentials_no_region,
        "PUT",
        "https://example.com/key",
        "hello",
        timestamp: @timestamp,
        service: "s3",
        signature_version: :sigv4a
      )
    end

    assert_raise ArgumentError, ~r/:region must be a string or nil/, fn ->
      S3Chunked.sign_request(@credentials, "PUT", @url, "hello",
        timestamp: @timestamp,
        signature_version: :sigv4a,
        region: false
      )
    end
  end

  test "rechunks an enumerable independently of source item boundaries with allow_small_chunks: true" do
    signed =
      S3Chunked.sign_request(
        @credentials,
        "PUT",
        @url,
        Stream.map(["a", "bc", "def"], & &1),
        timestamp: @timestamp,
        decoded_content_length: 6,
        chunk_size: 4,
        allow_small_chunks: true
      )

    wire = signed.body |> Enum.to_list() |> IO.iodata_to_binary()
    lines = String.split(wire, "\r\n")

    assert Enum.at(lines, 1) == "abcd"
    assert Enum.at(lines, 3) == "ef"
    assert String.starts_with?(Enum.at(lines, 0), "4;chunk-signature=")
    assert String.starts_with?(Enum.at(lines, 2), "2;chunk-signature=")
    assert String.starts_with?(Enum.at(lines, 4), "0;chunk-signature=")
    assert byte_size(wire) == signed.content_length
  end

  test "validates body lengths, trailers, and transport headers" do
    too_short =
      S3Chunked.sign_request(@credentials, "PUT", @url, Stream.map(["abc"], & &1),
        timestamp: @timestamp,
        decoded_content_length: 4
      )

    assert_raise ArgumentError, ~r/produced 3 decoded bytes; expected 4/, fn ->
      Enum.to_list(too_short.body)
    end

    too_long =
      S3Chunked.sign_request(@credentials, "PUT", @url, Stream.map(["abc"], & &1),
        timestamp: @timestamp,
        decoded_content_length: 2
      )

    assert_raise ArgumentError, ~r/produced more than the declared 2 decoded bytes/, fn ->
      Enum.to_list(too_long.body)
    end

    assert_raise ArgumentError, ~r/unsupported S3 trailing header/, fn ->
      S3Chunked.sign_request(@credentials, "PUT", @url, "body",
        trailers: %{"x-custom" => "value"}
      )
    end

    assert_raise ArgumentError, ~r/do not also pass a transfer-encoding header/, fn ->
      S3Chunked.sign_request(@credentials, "PUT", @url, "body",
        headers: %{"transfer-encoding" => "chunked"}
      )
    end

    signed =
      S3Chunked.sign_request(@credentials, "PUT", @url, "body",
        headers: %{
          "authorization" => "stale",
          "content-encoding" => "gzip, AWS-CHUNKED",
          "x-amz-content-sha256" => "stale",
          "x-amz-date" => "20000101T000000Z"
        }
      )

    assert signed.headers["content-encoding"] == "aws-chunked,gzip"
    refute signed.headers["authorization"] == "stale"
    refute signed.headers["x-amz-content-sha256"] == "stale"
    refute signed.headers["x-amz-date"] == "20000101T000000Z"
  end

  test "supports S3 Express session token options and preserves default session header" do
    creds = %Credentials{
      access_key_id: "AKIDEXAMPLE",
      secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
      session_token: "EXPRESS-SESSION-TOKEN",
      region: "us-east-1"
    }

    express_url =
      "https://bucket--use1-az4--x-s3.s3express-use1-az4.us-east-1.amazonaws.com/chunkObject.txt"

    for opt <- [auth_scheme: :s3express_session, s3express_session: true] do
      signed =
        S3Chunked.sign_request(
          creds,
          "PUT",
          express_url,
          "hello",
          [opt, timestamp: ~N[2015-08-30 12:36:00]]
        )

      assert signed.headers["x-amz-s3session-token"] == "EXPRESS-SESSION-TOKEN"
      refute Map.has_key?(signed.headers, "x-amz-security-token")

      [_, signed_headers_str] =
        Regex.run(~r/SignedHeaders=([^,]+),/, signed.headers["authorization"])

      signed_header_list = String.split(signed_headers_str, ";")
      assert "x-amz-s3session-token" in signed_header_list
      refute "x-amz-security-token" in signed_header_list
      assert signed.headers["authorization"] =~ "/20150830/us-east-1/s3express/aws4_request"
    end

    default_signed =
      S3Chunked.sign_request(creds, "PUT", express_url, "hello",
        timestamp: ~N[2015-08-30 12:36:00]
      )

    assert default_signed.headers["x-amz-security-token"] == "EXPRESS-SESSION-TOKEN"
    refute Map.has_key?(default_signed.headers, "x-amz-s3session-token")

    [_, default_signed_headers_str] =
      Regex.run(~r/SignedHeaders=([^,]+),/, default_signed.headers["authorization"])

    default_header_list = String.split(default_signed_headers_str, ";")
    assert "x-amz-security-token" in default_header_list
    refute "x-amz-s3session-token" in default_header_list
  end

  defp authorization_signature(authorization) do
    [_, signature] = Regex.run(~r/Signature=([0-9a-f]+)\z/, authorization)
    signature
  end

  defp wire_sigv4a_signature(header) do
    [_, signature] = Regex.run(~r/^[0-9a-f]+;chunk-signature=([0-9a-f]+\**)$/, header)
    assert byte_size(signature) == 144
    String.trim_trailing(signature, "*")
  end

  defp assert_crt_sigv4a_chunk_sig(previous_signature, chunk_sha256, signature) do
    string_to_sign =
      Enum.join(
        [
          "AWS4-ECDSA-P256-SHA256-PAYLOAD",
          "20130524T000000Z",
          "20130524/s3/aws4_request",
          previous_signature,
          @empty_sha256,
          chunk_sha256
        ],
        "\n"
      )

    assert SignatureV4a.verify(@crt_chunked_pub_key, string_to_sign, signature)
  end
end
