defmodule AWSAuth.SignatureV4aTest do
  use ExUnit.Case, async: true

  alias AWSAuth.Credentials
  alias AWSAuth.SignatureV4a
  alias AWSAuth.Utils

  @fixture_path Path.expand("fixtures/sigv4a_vectors.json", __DIR__)
  @fixture @fixture_path |> File.read!() |> Jason.decode!()

  @access_key "AKIDEXAMPLE"
  @secret_key "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
  @timestamp ~N[2015-08-30 12:36:00]
  @mrap_url "https://mfzwi23gnjvgw.mrap.accesspoint.s3-global.amazonaws.com/my-bucket/object.txt"

  @credentials %Credentials{
    access_key_id: @access_key,
    secret_access_key: @secret_key,
    region: "us-east-1"
  }

  @credentials_no_region %Credentials{
    access_key_id: @access_key,
    secret_access_key: @secret_key,
    region: nil
  }

  describe "AWS CRT key derivation vectors" do
    for vector <- @fixture["key_derivation"] do
      @vector vector

      test "derives P-256 key for #{@vector["id"]}" do
        expected_public =
          Base.decode16!("04" <> @vector["public_x"] <> @vector["public_y"], case: :mixed)

        assert SignatureV4a.derive_public_key(
                 @vector["access_key_id"],
                 @vector["secret_access_key"]
               ) == expected_public

        if private_hex = @vector["private_key"] do
          assert SignatureV4a.derive_private_key(
                   @vector["access_key_id"],
                   @vector["secret_access_key"]
                 ) == Base.decode16!(private_hex, case: :mixed)
        end
      end
    end

    test "derives a valid P-256 key for a long access key ID (aws-c-auth key_derivation_tests.c)" do
      long_access_key =
        "AKISORANDOMAASORANDOM" <> String.duplicate("F", 304) <> "f"

      public_key =
        SignatureV4a.derive_public_key(
          long_access_key,
          "q+jcrXGc+0zWN6uzclKVhvMmUsIfRPa4rlRandom"
        )

      assert <<0x04, _x::binary-size(32), _y::binary-size(32)>> = public_key
      sig = SignatureV4a.sign(long_access_key, "q+jcrXGc+0zWN6uzclKVhvMmUsIfRPa4rlRandom", "msg")
      assert SignatureV4a.verify(public_key, "msg", sig)
    end
  end

  describe "vendored aws-c-auth v4a test suite vectors" do
    @crt_public_key Base.decode16!(
                      "04" <> @fixture["public_key"]["x"] <> @fixture["public_key"]["y"],
                      case: :mixed
                    )

    for vector <- @fixture["vectors"] do
      @vector vector

      test "header vector #{@vector["id"]} matches aws-c-auth canonical request, STS, and ECDSA verification" do
        creds = %{@credentials | session_token: @vector["session_token"]}
        input_headers = Enum.map(@vector["headers"], fn [k, v] -> {k, v} end)

        assert SignatureV4a.verify(
                 @crt_public_key,
                 @vector["header_string_to_sign"],
                 @vector["header_signature"]
               )

        headers =
          AWSAuth.sign_authorization_header(
            creds,
            @vector["method"],
            @vector["url"],
            @vector["service"],
            headers: input_headers,
            payload: @vector["body"],
            timestamp: @timestamp,
            signature_version: :sigv4a,
            region_set: @vector["region_set"],
            apply_checksum_header: @vector["apply_checksum_header"],
            return_format: :map
          )

        assert headers["x-amz-region-set"] == @vector["region_set"]

        expected_signed_headers =
          @vector["header_canonical_request"]
          |> String.split("\n")
          |> Enum.at(-2)

        assert headers["authorization"] =~
                 "AWS4-ECDSA-P256-SHA256 " <>
                   "Credential=#{@access_key}/20150830/#{@vector["service"]}/aws4_request," <>
                   "SignedHeaders=#{expected_signed_headers},Signature="

        assert Utils.build_string_to_sign(
                 @vector["header_canonical_request"],
                 @vector["timestamp"],
                 "20150830/#{@vector["service"]}/aws4_request",
                 "AWS4-ECDSA-P256-SHA256"
               ) == @vector["header_string_to_sign"]

        assert SignatureV4a.verify(
                 @crt_public_key,
                 @vector["header_string_to_sign"],
                 signature(headers)
               )
      end

      test "query vector #{@vector["id"]} matches aws-c-auth canonical request, STS, and ECDSA verification" do
        creds = %{@credentials | session_token: @vector["session_token"]}
        input_headers = Enum.map(@vector["headers"], fn [k, v] -> {k, v} end)

        assert SignatureV4a.verify(
                 @crt_public_key,
                 @vector["query_string_to_sign"],
                 @vector["query_signature"]
               )

        signed_url =
          AWSAuth.sign_url(
            creds,
            @vector["method"],
            @vector["url"],
            @vector["service"],
            headers: input_headers,
            payload: @vector["body"],
            timestamp: @timestamp,
            signature_version: :sigv4a,
            region_set: @vector["region_set"],
            expires_in: @vector["expires_in"]
          )

        uri = URI.parse(signed_url)
        query = URI.decode_query(uri.query)

        assert query["X-Amz-Algorithm"] == "AWS4-ECDSA-P256-SHA256"

        assert query["X-Amz-Credential"] ==
                 "#{@access_key}/20150830/#{@vector["service"]}/aws4_request"

        assert query["X-Amz-Region-Set"] == @vector["region_set"]
        assert query["X-Amz-Expires"] == to_string(@vector["expires_in"])

        expected_signed_headers =
          @vector["query_canonical_request"]
          |> String.split("\n")
          |> Enum.at(-2)

        assert query["X-Amz-SignedHeaders"] == expected_signed_headers

        assert Utils.build_string_to_sign(
                 @vector["query_canonical_request"],
                 @vector["timestamp"],
                 "20150830/#{@vector["service"]}/aws4_request",
                 "AWS4-ECDSA-P256-SHA256"
               ) == @vector["query_string_to_sign"]

        assert SignatureV4a.verify(
                 @crt_public_key,
                 @vector["query_string_to_sign"],
                 query["X-Amz-Signature"]
               )
      end
    end
  end

  describe "region_set precedence and S3 Multi-Region Access Points" do
    test "1. explicit :region_set overrides caller header, MRAP default, and resolved region (header and query)" do
      headers =
        AWSAuth.sign_authorization_header(
          @credentials,
          "GET",
          @mrap_url,
          "s3",
          headers: %{"X-Amz-Region-Set" => "eu-west-1"},
          timestamp: @timestamp,
          signature_version: :sigv4a,
          region_set: "us-east-1,  us-west-2",
          return_format: :map
        )

      assert headers["x-amz-region-set"] == "us-east-1,us-west-2"
      assert_header_sigv4a_verifies(headers, "GET", "/my-bucket/object.txt", "s3")

      signed_url =
        AWSAuth.sign_url(
          @credentials,
          "GET",
          @mrap_url <> "?existing=value",
          "s3",
          headers: %{"x-amz-region-set" => "stale-header-value"},
          timestamp: @timestamp,
          signature_version: :sigv4a,
          region_set: ["us-east-1", "us-west-2"],
          expires_in: 60
        )

      query = signed_url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
      assert query["X-Amz-Region-Set"] == "us-east-1,us-west-2"
      assert query["X-Amz-SignedHeaders"] == "host"
      assert_query_sigv4a_verifies(signed_url, "GET", "s3", :unsigned)
    end

    test "2. caller-supplied x-amz-region-set header is preserved and canonicalized over MRAP default and resolved region" do
      for {url, creds} <- [
            {@mrap_url, @credentials_no_region},
            {@mrap_url, @credentials},
            {"https://bucket.s3.eu-west-1.amazonaws.com/object.txt", @credentials}
          ] do
        headers =
          AWSAuth.sign_authorization_header(
            creds,
            "GET",
            url,
            "s3",
            headers: %{"X-Amz-Region-Set" => " us-east-1 ,  us-west-2 "},
            timestamp: @timestamp,
            signature_version: :sigv4a,
            return_format: :map
          )

        assert headers["x-amz-region-set"] == "us-east-1,us-west-2"
        assert headers["authorization"] =~ "x-amz-region-set"
        assert_header_sigv4a_verifies(headers, "GET", URI.parse(url).path, "s3")

        signed_url =
          AWSAuth.sign_url(
            creds,
            "GET",
            url,
            "s3",
            headers: [{"X-Amz-Region-Set", "us-east-1"}, {"x-amz-region-set", "us-west-2"}],
            timestamp: @timestamp,
            signature_version: :sigv4a,
            expires_in: 60
          )

        query = signed_url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
        assert query["X-Amz-Region-Set"] == "us-east-1,us-west-2"
        assert query["X-Amz-SignedHeaders"] == "host"
        assert_query_sigv4a_verifies(signed_url, "GET", "s3", :unsigned)
      end
    end

    test "2b. invalid caller-supplied x-amz-region-set header raises instead of silently falling back" do
      assert_raise ArgumentError,
                   ~r/x-amz-region-set header must be a non-empty region string/,
                   fn ->
                     AWSAuth.sign_authorization_header(
                       @credentials,
                       "GET",
                       @mrap_url,
                       "s3",
                       headers: %{"X-Amz-Region-Set" => "   "},
                       signature_version: :sigv4a
                     )
                   end

      assert_raise ArgumentError,
                   ~r/x-amz-region-set header must be a non-empty region string/,
                   fn ->
                     AWSAuth.sign_url(
                       @credentials,
                       "GET",
                       @mrap_url,
                       "s3",
                       headers: %{"X-Amz-Region-Set" => "bad region"},
                       signature_version: :sigv4a
                     )
                   end
    end

    test "3. S3 MRAP hosts default to \"*\" over credentials.region, explicit :region, and credentials without a region" do
      mrap_urls = [
        @mrap_url,
        "https://MFZWI23GNJVGW.MRAP.ACCESSPOINT.S3-GLOBAL.AMAZONAWS.COM/my-bucket/object.txt",
        "https://mfzwi23gnjvgw.mrap.accesspoint.s3-global.dualstack.amazonaws.com/my-bucket/object.txt",
        "https://mfzwi23gnjvgw.mrap.accesspoint.s3-global.amazonaws.com.cn/my-bucket/object.txt"
      ]

      for url <- mrap_urls,
          {creds, extra_opts} <- [
            {@credentials_no_region, []},
            {@credentials, []},
            {@credentials, [region: "eu-west-1"]}
          ] do
        headers =
          AWSAuth.sign_authorization_header(
            creds,
            "GET",
            url,
            nil,
            [timestamp: @timestamp, signature_version: :sigv4a, return_format: :map] ++ extra_opts
          )

        assert headers["x-amz-region-set"] == "*"
        assert headers["authorization"] =~ "/20150830/s3/aws4_request"
        assert_header_sigv4a_verifies(headers, "GET", "/my-bucket/object.txt", "s3")

        signed_url =
          AWSAuth.sign_url(
            creds,
            "GET",
            url,
            nil,
            [timestamp: @timestamp, signature_version: :sigv4a, expires_in: 60] ++ extra_opts
          )

        query = signed_url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
        assert query["X-Amz-Region-Set"] == "*"
        assert signed_url =~ "X-Amz-Region-Set=%2A"
        assert query["X-Amz-Credential"] == "#{@access_key}/20150830/s3/aws4_request"
        assert_query_sigv4a_verifies(signed_url, "GET", "s3", :unsigned)
      end

      # Positional API with nil region also defaults to "*" for MRAP hosts
      pos_headers =
        AWSAuth.sign_authorization_header(
          @access_key,
          @secret_key,
          "GET",
          @mrap_url,
          nil,
          "s3",
          %{},
          "",
          @timestamp,
          nil,
          signature_version: :sigv4a
        )
        |> Map.new()

      assert pos_headers["x-amz-region-set"] == "*"

      pos_url =
        AWSAuth.sign_url(
          @access_key,
          @secret_key,
          "GET",
          @mrap_url,
          nil,
          "s3",
          %{},
          @timestamp,
          "",
          nil,
          signature_version: :sigv4a
        )

      assert URI.decode_query(URI.parse(pos_url).query)["X-Amz-Region-Set"] == "*"
    end

    test "4. non-MRAP hosts fall back to resolved region or raise a clear error when no region is available" do
      # URL region with credentials without a region
      url_region_headers =
        AWSAuth.sign_authorization_header(
          @credentials_no_region,
          "GET",
          "https://bucket.s3.eu-west-1.amazonaws.com/key",
          "s3",
          timestamp: @timestamp,
          signature_version: :sigv4a,
          return_format: :map
        )

      assert url_region_headers["x-amz-region-set"] == "eu-west-1"

      url_region_query =
        AWSAuth.sign_url(
          @credentials_no_region,
          "GET",
          "https://bucket.s3.eu-west-1.amazonaws.com/key",
          "s3",
          timestamp: @timestamp,
          signature_version: :sigv4a
        )
        |> URI.parse()
        |> Map.fetch!(:query)
        |> URI.decode_query()

      assert url_region_query["X-Amz-Region-Set"] == "eu-west-1"

      # credentials.region covers non-regional hosts
      cred_region_headers =
        AWSAuth.sign_authorization_header(
          %{@credentials | region: "ap-southeast-1"},
          "GET",
          "http://localhost:4566/bucket/key",
          "s3",
          timestamp: @timestamp,
          signature_version: :sigv4a,
          return_format: :map
        )

      assert cred_region_headers["x-amz-region-set"] == "ap-southeast-1"

      # Explicit :region covers non-regional hosts with regionless credentials
      explicit_region_headers =
        AWSAuth.sign_authorization_header(
          @credentials_no_region,
          "GET",
          "http://localhost:4566/bucket/key",
          "s3",
          region: "ca-central-1",
          timestamp: @timestamp,
          signature_version: :sigv4a,
          return_format: :map
        )

      assert explicit_region_headers["x-amz-region-set"] == "ca-central-1"

      # Non-MRAP, non-regional hosts with credentials without a region raise a clear error
      for url <- [
            "http://localhost:4566/bucket/key",
            "https://storage.example.com/bucket/key",
            "https://bucket.s3-accelerate.amazonaws.com/key"
          ] do
        assert_raise ArgumentError, ~r/could not determine a SigV4a region set/, fn ->
          AWSAuth.sign_authorization_header(
            @credentials_no_region,
            "GET",
            url,
            "s3",
            timestamp: @timestamp,
            signature_version: :sigv4a
          )
        end

        assert_raise ArgumentError, ~r/could not determine a SigV4a region set/, fn ->
          AWSAuth.sign_url(
            @credentials_no_region,
            "GET",
            url,
            "s3",
            timestamp: @timestamp,
            signature_version: :sigv4a
          )
        end
      end

      # Positional API with nil region on non-regional non-MRAP host also raises cleanly (no infinite loop)
      assert_raise ArgumentError, ~r/could not determine a SigV4a region set/, fn ->
        AWSAuth.sign_authorization_header(
          @access_key,
          @secret_key,
          "GET",
          "http://localhost:4566/bucket/key",
          nil,
          "s3",
          %{},
          "",
          @timestamp,
          nil,
          signature_version: :sigv4a
        )
      end

      assert_raise ArgumentError, ~r/could not determine a SigV4a region set/, fn ->
        AWSAuth.sign_url(
          @access_key,
          @secret_key,
          "GET",
          "http://localhost:4566/bucket/key",
          nil,
          "s3",
          %{},
          @timestamp,
          "",
          nil,
          signature_version: :sigv4a
        )
      end
    end

    test "validates signing options" do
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
          @mrap_url,
          "s3",
          headers: %{"x-amz-region-set" => "*"},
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

      for invalid <- [
            ["us-east-1,"],
            [",us-east-1"],
            ["us-east-1,,us-west-2"],
            [42],
            [%{region: "us-east-1"}],
            [~c"us-east-1"],
            ["us-east-1\0"],
            ["us-east-1\x7F"],
            [<<0xFF>>],
            <<0xFF>>,
            ["us-east-1\r\n"],
            ["us-east-1\v"],
            ["us-east-1\f"],
            ["us-east-1\t"],
            ["us-east-1 us-west-2"],
            "us-east-1\v",
            "us-east-1\f",
            "us-east-1\u0085",
            "us-east-1\u00A0foo",
            "us-east-1é"
          ] do
        assert_raise ArgumentError, ~r/:region_set must be a non-empty region string/, fn ->
          AWSAuth.sign_authorization_header(
            @credentials,
            "GET",
            @mrap_url,
            "s3",
            signature_version: :sigv4a,
            region_set: invalid
          )
        end
      end

      assert_raise ArgumentError, ~r/x-amz-region-set is required in the AWS signature/, fn ->
        AWSAuth.sign_authorization_header(
          @credentials,
          "GET",
          @mrap_url,
          "s3",
          signature_version: :sigv4a,
          unsigned_headers: ["x-amz-region-set"]
        )
      end

      for version <- [:sigv4, :sigv4a],
          header <- ["host", "Host", "x-amz-date", "X-Amz-Date"] do
        assert_raise ArgumentError,
                     ~r/#{String.downcase(header)} is required in the AWS signature/,
                     fn ->
                       AWSAuth.sign_authorization_header(
                         @credentials,
                         "GET",
                         @mrap_url,
                         "s3",
                         signature_version: version,
                         unsigned_headers: [header]
                       )
                     end
      end

      for version <- [:sigv4, :sigv4a], header <- ["host", "Host"] do
        assert_raise ArgumentError, ~r/host is required in the AWS signature/, fn ->
          AWSAuth.sign_url(
            @credentials,
            "GET",
            @mrap_url,
            "s3",
            signature_version: version,
            unsigned_headers: [header]
          )
        end
      end

      for signer <- [&AWSAuth.sign_authorization_header/5, &AWSAuth.sign_url/5] do
        assert_raise ArgumentError, ~r/:region must be a string or nil/, fn ->
          signer.(
            @credentials,
            "GET",
            "https://example.amazonaws.com/",
            "service",
            signature_version: :sigv4a,
            region: 42
          )
        end
      end
    end
  end

  defp signature(headers) do
    [_, signature] = Regex.run(~r/Signature=([0-9a-f]+)\z/, headers["authorization"])
    signature
  end

  defp assert_header_sigv4a_verifies(headers, method, path, service) do
    to_sign = Map.delete(headers, "authorization")
    payload_hash = Map.fetch!(headers, "x-amz-content-sha256")
    uri_escape = not Utils.s3_family?(service)

    canonical_request =
      Utils.build_canonical_request(method, path, [], to_sign, payload_hash, uri_escape)

    string_to_sign =
      Utils.build_string_to_sign(
        canonical_request,
        headers["x-amz-date"],
        "20150830/#{service}/aws4_request",
        "AWS4-ECDSA-P256-SHA256"
      )

    public_key = SignatureV4a.derive_public_key(@access_key, @secret_key)
    assert SignatureV4a.verify(public_key, string_to_sign, signature(headers))
  end

  defp assert_query_sigv4a_verifies(signed_url, method, service, hashed_payload) do
    uri = URI.parse(signed_url)
    params = Enum.to_list(URI.query_decoder(uri.query))
    query = Map.new(params)
    params_without_signature = Enum.reject(params, &(elem(&1, 0) == "X-Amz-Signature"))
    uri_escape = not Utils.s3_family?(service)

    canonical_request =
      Utils.build_canonical_request(
        method,
        uri.path || "/",
        params_without_signature,
        %{"host" => Utils.host_header(uri)},
        hashed_payload,
        uri_escape
      )

    string_to_sign =
      Utils.build_string_to_sign(
        canonical_request,
        query["X-Amz-Date"],
        "20150830/#{service}/aws4_request",
        "AWS4-ECDSA-P256-SHA256"
      )

    public_key = SignatureV4a.derive_public_key(@access_key, @secret_key)
    assert SignatureV4a.verify(public_key, string_to_sign, query["X-Amz-Signature"])
  end
end
