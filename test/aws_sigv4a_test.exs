defmodule AWSAuth.SignatureV4aTest do
  use ExUnit.Case, async: true

  alias AWSAuth.Credentials
  alias AWSAuth.SignatureV4a
  alias AWSAuth.Utils

  @access_key "AKIDEXAMPLE"
  @secret_key "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
  @timestamp ~N[2015-08-30 12:36:00]
  @empty_sha256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

  @credentials %Credentials{
    access_key_id: @access_key,
    secret_access_key: @secret_key,
    region: "us-east-1"
  }

  test "derives the AWS SigV4a example P-256 public key" do
    assert SignatureV4a.derive_public_key(@access_key, @secret_key) ==
             Base.decode16!(
               "04" <>
                 "B6618F6A65740A99E650B33B6B4B5BD0D43B176D721A3EDFEA7E7D2D56D936B1" <>
                 "865ED22A7EADC9C5CB9D2CBACA1B3699139FEDC5043DC6661864218330C8E518"
             )
  end

  test "signs and verifies an AWS SigV4a header request" do
    headers =
      AWSAuth.sign_authorization_header(
        @credentials,
        "GET",
        "https://example.amazonaws.com/",
        "service",
        timestamp: @timestamp,
        signature_version: :sigv4a,
        region_set: "us-east-1",
        apply_checksum_header: false,
        return_format: :map
      )

    assert headers["x-amz-region-set"] == "us-east-1"

    spaced_region_set =
      AWSAuth.sign_authorization_header(
        @credentials,
        "GET",
        "https://example.amazonaws.com/",
        "service",
        signature_version: :sigv4a,
        region_set: "us-east-1,  us-west-2",
        return_format: :map
      )

    assert spaced_region_set["x-amz-region-set"] == "us-east-1,us-west-2"

    assert headers["authorization"] =~
             "AWS4-ECDSA-P256-SHA256 " <>
               "Credential=AKIDEXAMPLE/20150830/service/aws4_request," <>
               "SignedHeaders=host;x-amz-date;x-amz-region-set,Signature="

    canonical_request =
      "GET\n" <>
        "/\n" <>
        "\n" <>
        "host:example.amazonaws.com\n" <>
        "x-amz-date:20150830T123600Z\n" <>
        "x-amz-region-set:us-east-1\n" <>
        "\n" <>
        "host;x-amz-date;x-amz-region-set\n" <>
        @empty_sha256

    assert Utils.hash_sha256(canonical_request) ==
             "cf59db423e841c8b7e3444158185aa261b724a5c27cbe762676f3eed19f4dc02"

    string_to_sign =
      Utils.build_string_to_sign(
        canonical_request,
        "20150830T123600Z",
        "20150830/service/aws4_request",
        "AWS4-ECDSA-P256-SHA256"
      )

    public_key = SignatureV4a.derive_public_key(@access_key, @secret_key)
    assert SignatureV4a.verify(public_key, string_to_sign, signature(headers))
  end

  test "presigns a URL with a region set and region-free credential scope" do
    signed_url =
      AWSAuth.sign_url(
        @credentials,
        "GET",
        "https://example.amazonaws.com/resource?existing=value",
        "service",
        headers: %{"x-amz-region-set" => "stale-header-value"},
        timestamp: @timestamp,
        signature_version: :sigv4a,
        region_set: ["us-east-1", "us-west-2"],
        expires_in: 60
      )

    uri = URI.parse(signed_url)
    params = Enum.to_list(URI.query_decoder(uri.query))
    query = Map.new(params)

    assert query["X-Amz-Algorithm"] == "AWS4-ECDSA-P256-SHA256"
    assert query["X-Amz-Credential"] == "AKIDEXAMPLE/20150830/service/aws4_request"
    assert query["X-Amz-Region-Set"] == "us-east-1,us-west-2"
    assert query["X-Amz-SignedHeaders"] == "host"

    signature = query["X-Amz-Signature"]
    params_without_signature = Enum.reject(params, &(elem(&1, 0) == "X-Amz-Signature"))

    canonical_request =
      Utils.build_canonical_request(
        "GET",
        "/resource",
        params_without_signature,
        %{"host" => "example.amazonaws.com"},
        @empty_sha256
      )

    string_to_sign =
      Utils.build_string_to_sign(
        canonical_request,
        "20150830T123600Z",
        "20150830/service/aws4_request",
        "AWS4-ECDSA-P256-SHA256"
      )

    public_key = SignatureV4a.derive_public_key(@access_key, @secret_key)
    assert SignatureV4a.verify(public_key, string_to_sign, signature)
  end

  test "defaults the region set and validates signing options" do
    headers =
      AWSAuth.sign_authorization_header(
        @credentials,
        "GET",
        "https://example.amazonaws.com/",
        "service",
        timestamp: @timestamp,
        signature_version: :sigv4a,
        apply_checksum_header: false,
        return_format: :map
      )

    assert headers["x-amz-region-set"] == "us-east-1"

    assert_raise ArgumentError, ~r/:signature_version must be :sigv4 or :sigv4a/, fn ->
      AWSAuth.sign_authorization_header(
        @credentials,
        "GET",
        "https://example.amazonaws.com/",
        "service",
        signature_version: :sigv5
      )
    end

    assert_raise ArgumentError, ~r/:region_set must be a non-empty region string/, fn ->
      AWSAuth.sign_authorization_header(
        @credentials,
        "GET",
        "https://example.amazonaws.com/",
        "service",
        signature_version: :sigv4a,
        region_set: ""
      )
    end

    assert_raise ArgumentError, ~r/:region_set must be a non-empty region string/, fn ->
      AWSAuth.sign_authorization_header(
        @credentials,
        "GET",
        "https://example.amazonaws.com/",
        "service",
        signature_version: :sigv4a,
        region_set: []
      )
    end
  end

  defp signature(headers) do
    [_, signature] = Regex.run(~r/Signature=([0-9a-f]+)\z/, headers["authorization"])
    signature
  end
end
