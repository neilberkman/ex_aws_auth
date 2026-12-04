defmodule AWSAuth.S3ChunkedTest do
  use ExUnit.Case, async: true

  alias AWSAuth.Credentials
  alias AWSAuth.S3Chunked
  alias AWSAuth.SignatureV4a
  alias AWSAuth.Utils

  @credentials %Credentials{
    access_key_id: "AKIAIOSFODNN7EXAMPLE",
    secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    region: "us-east-1"
  }
  @timestamp ~N[2013-05-24 00:00:00]
  @url "https://s3.amazonaws.com/examplebucket/chunkObject.txt"
  @empty_sha256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

  test "matches the AWS S3 signed streaming example" do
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
        "0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n"

    assert wire == expected
    assert byte_size(wire) == signed.content_length
  end

  test "signs S3 checksum trailers with every transmitted request header" do
    signed =
      S3Chunked.sign_request(@credentials, "PUT", @url, :binary.copy("a", 65 * 1024),
        timestamp: @timestamp,
        chunk_size: 64 * 1024,
        headers: %{"x-amz-storage-class" => "REDUCED_REDUNDANCY"},
        trailers: %{"x-amz-checksum-crc32c" => "sOO8/Q=="}
      )

    assert signed.content_length == 66_946
    assert signed.headers["x-amz-trailer"] == "x-amz-checksum-crc32c"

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

  test "rechunks an enumerable independently of source item boundaries" do
    signed =
      S3Chunked.sign_request(
        @credentials,
        "PUT",
        @url,
        Stream.map(["a", "bc", "def"], & &1),
        timestamp: @timestamp,
        decoded_content_length: 6,
        chunk_size: 4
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

  test "SigV4a pads wire signatures to a fixed length and each signature verifies" do
    credentials = %Credentials{
      access_key_id: "AKIDEXAMPLE",
      secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
      region: "us-east-1"
    }

    signed =
      S3Chunked.sign_request(
        credentials,
        "PUT",
        "https://s3.amazonaws.com/bucket/key",
        "abcdef",
        timestamp: ~N[2015-08-30 12:36:00],
        chunk_size: 4,
        signature_version: :sigv4a,
        region_set: "*"
      )

    assert signed.headers["x-amz-region-set"] == "*"

    assert signed.headers["x-amz-content-sha256"] ==
             "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD"

    assert signed.headers["authorization"] =~
             "Credential=AKIDEXAMPLE/20150830/s3/aws4_request"

    public_key =
      SignatureV4a.derive_public_key(
        credentials.access_key_id,
        credentials.secret_access_key
      )

    headers_without_authorization = Map.delete(signed.headers, "authorization")

    canonical_request =
      Utils.build_canonical_request(
        "PUT",
        "/bucket/key",
        [],
        headers_without_authorization,
        "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD",
        false
      )

    request_string_to_sign =
      Utils.build_string_to_sign(
        canonical_request,
        "20150830T123600Z",
        "20150830/s3/aws4_request",
        "AWS4-ECDSA-P256-SHA256"
      )

    request_signature = authorization_signature(signed.headers["authorization"])
    assert SignatureV4a.verify(public_key, request_string_to_sign, request_signature)

    wire = signed.body |> Enum.to_list() |> IO.iodata_to_binary()

    [chunk1_header, "abcd", chunk2_header, "ef", final_header, "", ""] =
      String.split(wire, "\r\n")

    chunk1_signature = wire_signature(chunk1_header)
    chunk2_signature = wire_signature(chunk2_header)
    final_signature = wire_signature(final_header)

    assert_stream_signature(public_key, request_signature, "abcd", chunk1_signature)
    assert_stream_signature(public_key, chunk1_signature, "ef", chunk2_signature)
    assert_stream_signature(public_key, chunk2_signature, "", final_signature)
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

  defp authorization_signature(authorization) do
    [_, signature] = Regex.run(~r/Signature=([0-9a-f]+)\z/, authorization)
    signature
  end

  defp wire_signature(header) do
    [_, signature] = Regex.run(~r/^[0-9a-f]+;chunk-signature=([0-9a-f]+\**)$/, header)
    assert byte_size(signature) == 144
    String.trim_trailing(signature, "*")
  end

  defp assert_stream_signature(public_key, previous_signature, chunk, signature) do
    string_to_sign =
      Enum.join(
        [
          "AWS4-ECDSA-P256-SHA256-PAYLOAD",
          "20150830T123600Z",
          "20150830/s3/aws4_request",
          previous_signature,
          @empty_sha256,
          Utils.hash_sha256(chunk)
        ],
        "\n"
      )

    assert SignatureV4a.verify(public_key, string_to_sign, signature)
  end
end
