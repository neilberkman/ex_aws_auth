defmodule AWSAuth.HardeningTest do
  use ExUnit.Case, async: true

  alias AWSAuth.Credentials
  alias AWSAuth.EventStream
  alias AWSAuth.Req, as: AWSReq

  defmodule CaptureAdapter do
    def run(request) do
      request
      |> Req.Request.get_private(:capture_test_pid)
      |> send({:captured_request, request})

      case Req.Request.get_private(request, :capture_redirect_fun) do
        nil -> {request, Req.Response.new(status: 200)}
        fun -> {request, fun.(request)}
      end
    end
  end

  @time ~N[2025-01-01 00:00:00]
  @url "https://s3.us-east-1.amazonaws.com/b/k"
  @creds %Credentials{
    access_key_id: "AKIDEXAMPLE",
    region: "us-east-1",
    secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  }

  describe "credential validation" do
    test "header and URL signing raise on a missing access key or secret" do
      for creds <- [
            Credentials.from_map(%{}),
            %{@creds | access_key_id: nil},
            %{@creds | access_key_id: ""},
            %{@creds | secret_access_key: nil},
            %{@creds | secret_access_key: ""}
          ] do
        assert_raise ArgumentError, ~r/is missing/, fn ->
          AWSAuth.sign_authorization_header(creds, "GET", @url, "s3", timestamp: @time)
        end

        assert_raise ArgumentError, ~r/is missing/, fn ->
          AWSAuth.sign_url(creds, "GET", @url, "s3", timestamp: @time)
        end
      end
    end

    test "the error never contains the other credential" do
      error =
        assert_raise ArgumentError, fn ->
          AWSAuth.sign_url(%{@creds | access_key_id: nil}, "GET", @url, "s3")
        end

      refute Exception.message(error) =~ @creds.secret_access_key
    end

    test "non-struct credentials raise ArgumentError without leaking secrets in the stack trace" do
      secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
      token = "EXAMPLE-SESSION-TOKEN"

      plain_map = %{
        access_key_id: "AKIDEXAMPLE",
        secret_access_key: secret,
        session_token: token
      }

      keyword_creds = [
        access_key_id: "AKIDEXAMPLE",
        secret_access_key: secret,
        session_token: token
      ]

      calls = [
        fn creds -> AWSAuth.sign_authorization_header(creds, "GET", @url, "s3") end,
        fn creds ->
          AWSAuth.sign_authorization_header(creds, "GET", @url, "s3", timestamp: @time)
        end,
        fn creds -> AWSAuth.sign_url(creds, "GET", @url, "s3") end,
        fn creds -> AWSAuth.sign_url(creds, "GET", @url, "s3", timestamp: @time) end,
        fn creds -> AWSAuth.S3Chunked.sign_request(creds, "PUT", @url, "body") end,
        fn creds ->
          AWSAuth.S3Chunked.sign_request(creds, "PUT", @url, "body", timestamp: @time)
        end,
        fn creds -> EventStream.sign_event(creds, "transcribe", "00", <<>>, "", @time) end,
        fn creds ->
          EventStream.sign_event(creds, "transcribe", "00", <<>>, "", @time, region: "us-east-1")
        end,
        fn creds -> EventStream.sign_message(creds, "transcribe", "00", "", @time) end,
        fn creds ->
          EventStream.sign_message(creds, "transcribe", "00", "", @time, region: "us-east-1")
        end
      ]

      for invalid_creds <- [plain_map, keyword_creds], call <- calls do
        formatted =
          try do
            call.(invalid_creds)
            flunk("expected ArgumentError")
          rescue
            e in ArgumentError ->
              assert Exception.message(e) =~ "AWSAuth.Credentials"
              Exception.format(:error, e, __STACKTRACE__)

            e ->
              flunk(
                "expected ArgumentError, got #{inspect(e.__struct__)}: #{Exception.format(:error, e, __STACKTRACE__)}"
              )
          end

        refute formatted =~ secret
        refute formatted =~ token
      end
    end

    test "event signing requires the secret but not the access key" do
      secret_only = %Credentials{secret_access_key: "SK", region: "us-east-1"}
      assert {_frame, _sig} = EventStream.sign_message(secret_only, "bedrock", "00", "p", @time)

      assert_raise ArgumentError, ~r/secret access key is missing/, fn ->
        EventStream.sign_message(%Credentials{region: "us-east-1"}, "bedrock", "00", "p", @time)
      end
    end

    test "AWSAuth.Req.attach/2 option validation and credential type errors never echo secrets" do
      secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
      token = "IQoJb3JpZ2luX2VjSESSIONTOKENEXAMPLE0123456789"

      kw_creds = [
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: secret,
        session_token: token,
        region: "us-east-1"
      ]

      map_creds = Map.new(kw_creds)

      cases = [
        {"unknown option with keyword credentials",
         [credentials: kw_creds, sevice: "s3", service: "s3"], ~r/unknown keys.*\[:sevice\]/},
        {"duplicate option with keyword credentials",
         [credentials: kw_creds, service: "s3", service: "s3"], ~r/duplicate keys.*\[:service\]/},
        {"unknown option with map credentials",
         [credentials: map_creds, service: "s3", regoin: "us-east-1"],
         ~r/unknown keys.*\[:regoin\]/},
        {"duplicate credentials option",
         [credentials: kw_creds, credentials: map_creds, service: "s3"],
         ~r/duplicate keys.*\[:credentials\]/},
        {"unsupported tuple credentials", [credentials: {secret, token}, service: "s3"],
         ~r/credentials/i},
        {"non-keyword list credentials", [credentials: [secret, token], service: "s3"],
         ~r/credentials/i},
        {"non-Credentials struct credentials",
         [credentials: URI.parse("https://#{secret}:#{token}@example.com"), service: "s3"],
         ~r/credentials/i},
        {"non-list opts map", %{credentials: map_creds, service: "s3"}, ~r/keyword list/i},
        {"non-keyword opts list", [{:credentials, kw_creds}, secret], ~r/keyword list/i}
      ]

      for {label, opts, pattern} <- cases do
        formatted =
          try do
            AWSReq.attach(Req.new(), opts)
            flunk("expected ArgumentError for #{label}")
          rescue
            e in ArgumentError ->
              assert Exception.message(e) =~ pattern,
                     "unexpected message for #{label}: #{Exception.message(e)}"

              Exception.format(:error, e, __STACKTRACE__)

            e ->
              flunk(
                "expected ArgumentError for #{label}, got #{inspect(e.__struct__)}: " <>
                  Exception.format(:error, e, __STACKTRACE__)
              )
          end

        refute formatted =~ secret, "leaked secret in #{label}: #{formatted}"
        refute formatted =~ token, "leaked session token in #{label}: #{formatted}"
      end
    end

    test "Credentials.from_map/1 raises a fixed ArgumentError on unsupported types without echoing secrets" do
      secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
      token = "IQoJb3JpZ2luX2VjSESSIONTOKENEXAMPLE0123456789"

      for bad <- [{secret, token}, [secret, token], URI.parse("https://#{secret}@example.com")] do
        formatted =
          try do
            Credentials.from_map(bad)
            flunk("expected ArgumentError")
          rescue
            e in ArgumentError ->
              Exception.format(:error, e, __STACKTRACE__)
          end

        refute formatted =~ secret
        refute formatted =~ token
      end
    end

    test "non-binary session_token raises ArgumentError without echoing the value" do
      token = "IQoJb3JpZ2luX2VjSESSIONTOKENEXAMPLE0123456789"
      bad_creds = %{@creds | session_token: {:system, token}}

      calls = [
        fn ->
          AWSAuth.sign_authorization_header(bad_creds, "GET", @url, "s3", timestamp: @time)
        end,
        fn -> AWSAuth.sign_url(bad_creds, "GET", @url, "s3", timestamp: @time) end,
        fn -> AWSAuth.S3Chunked.sign_request(bad_creds, "PUT", @url, "body", timestamp: @time) end
      ]

      for call <- calls do
        formatted =
          try do
            call.()
            flunk("expected ArgumentError")
          rescue
            e in ArgumentError ->
              assert Exception.message(e) =~ ~r/session token/i
              Exception.format(:error, e, __STACKTRACE__)

            e ->
              flunk(
                "expected ArgumentError, got #{inspect(e.__struct__)}: " <>
                  Exception.format(:error, e, __STACKTRACE__)
              )
          end

        refute formatted =~ token
      end
    end

    test "S3Chunked option errors never echo SSE-C keys and inspect/1 redacts sensitive headers" do
      token = "IQoJb3JpZ2luX2VjSESSIONTOKENEXAMPLE0123456789"
      ssec_key = "c3NlLWMta2V5LWV4YW1wbGUtMzItYnl0ZXM="
      ssec_md5 = "bWQ1LWV4YW1wbGUtbWQ1"

      headers = %{
        "x-amz-server-side-encryption-customer-algorithm" => "AES256",
        "x-amz-server-side-encryption-customer-key" => ssec_key,
        "x-amz-server-side-encryption-customer-key-md5" => ssec_md5
      }

      for {label, opts, pattern} <- [
            {"unknown option", [headers: headers, chunksize: 8192],
             ~r/unknown keys.*\[:chunksize\]/},
            {"duplicate option", [headers: headers, region: "us-east-1", region: "us-west-2"],
             ~r/duplicate keys.*\[:region\]/},
            {"non-list opts", %{headers: headers}, ~r/keyword list/i}
          ] do
        formatted =
          try do
            AWSAuth.S3Chunked.sign_request(@creds, "PUT", @url, "body", opts)
            flunk("expected ArgumentError for #{label}")
          rescue
            e in ArgumentError ->
              assert Exception.message(e) =~ pattern
              Exception.format(:error, e, __STACKTRACE__)

            e ->
              flunk(
                "expected ArgumentError for #{label}, got #{inspect(e.__struct__)}: " <>
                  Exception.format(:error, e, __STACKTRACE__)
              )
          end

        refute formatted =~ ssec_key, "leaked SSE-C key in #{label}: #{formatted}"
        refute formatted =~ ssec_md5, "leaked SSE-C md5 in #{label}: #{formatted}"
      end

      assert_raise ArgumentError, ~r/unknown keys.*\[:bogus\]/, fn ->
        AWSAuth.S3Chunked.encoded_content_length(10, 8192, :sigv4, %{}, bogus: true)
      end

      creds_with_token = %{@creds | session_token: token}

      signed_standard =
        AWSAuth.S3Chunked.sign_request(creds_with_token, "PUT", @url, "body",
          timestamp: @time,
          headers: headers
        )

      inspected_standard = inspect(signed_standard, limit: :infinity, printable_limit: :infinity)
      refute inspected_standard =~ token
      refute inspected_standard =~ ssec_key
      refute inspected_standard =~ ssec_md5
      refute inspected_standard =~ "Signature="
      assert inspected_standard =~ "x-amz-security-token"
      assert inspected_standard =~ "authorization"
      assert inspected_standard =~ "x-amz-server-side-encryption-customer-key"
      assert inspected_standard =~ "x-amz-server-side-encryption-customer-key-md5"
      assert inspected_standard =~ "AES256"

      express_url = "https://b--use1-az4--x-s3.s3express-use1-az4.us-east-1.amazonaws.com/key"

      signed_express =
        AWSAuth.S3Chunked.sign_request(creds_with_token, "PUT", express_url, "body",
          timestamp: @time,
          auth_scheme: :s3express_session
        )

      inspected_express = inspect(signed_express, limit: :infinity, printable_limit: :infinity)
      refute inspected_express =~ token
      refute inspected_express =~ "Signature="
      assert inspected_express =~ "x-amz-s3session-token"
      assert inspected_express =~ "authorization"
    end
  end

  describe "signing field byte validation" do
    @bad_scope_values [
      {"CR", "val\revil-marker"},
      {"comma", "val,evil-marker"},
      {"LF", "val\nevil-marker"},
      {"CRLF", "val\r\nx-evil: evil-marker"},
      {"space", "val evil-marker"},
      {"slash", "val/evil-marker"},
      {"non-ASCII", "val\u00E9evil-marker"},
      {"high byte", <<"val", 0x80, "evil-marker">>}
    ]

    test "rejects invalid bytes in region on header, query, and S3 chunked paths" do
      for {_label, bad_region} <- @bad_scope_values do
        for call <- [
              fn ->
                AWSAuth.sign_authorization_header(@creds, "GET", @url, "s3",
                  region: bad_region,
                  timestamp: @time
                )
              end,
              fn ->
                AWSAuth.sign_url(@creds, "GET", @url, "s3",
                  region: bad_region,
                  timestamp: @time
                )
              end,
              fn ->
                AWSAuth.S3Chunked.sign_request(@creds, "PUT", @url, "body",
                  region: bad_region,
                  timestamp: @time
                )
              end
            ] do
          error = assert_raise ArgumentError, call
          assert Exception.message(error) =~ ~r/region/i
          refute Exception.message(error) =~ "evil-marker"
        end
      end
    end

    test "rejects invalid bytes in service on header, query, and S3 chunked paths" do
      for {_label, bad_service} <- @bad_scope_values do
        for call <- [
              fn ->
                AWSAuth.sign_authorization_header(@creds, "GET", @url, bad_service,
                  timestamp: @time
                )
              end,
              fn ->
                AWSAuth.sign_url(@creds, "GET", @url, bad_service, timestamp: @time)
              end,
              fn ->
                AWSAuth.S3Chunked.sign_request(@creds, "PUT", @url, "body",
                  service: bad_service,
                  timestamp: @time
                )
              end
            ] do
          error = assert_raise ArgumentError, call
          assert Exception.message(error) =~ ~r/service/i
          refute Exception.message(error) =~ "evil-marker"
        end
      end
    end

    test "rejects invalid bytes in access key ID on header, query, and S3 chunked paths" do
      bad_keys = @bad_scope_values

      for {_label, bad_key} <- bad_keys do
        bad_creds = %{@creds | access_key_id: bad_key}

        for call <- [
              fn ->
                AWSAuth.sign_authorization_header(bad_creds, "GET", @url, "s3", timestamp: @time)
              end,
              fn ->
                AWSAuth.sign_url(bad_creds, "GET", @url, "s3", timestamp: @time)
              end,
              fn ->
                AWSAuth.S3Chunked.sign_request(bad_creds, "PUT", @url, "body", timestamp: @time)
              end
            ] do
          error = assert_raise ArgumentError, call
          assert Exception.message(error) =~ ~r/access key/i
          refute Exception.message(error) =~ "evil-marker"
        end
      end
    end
  end

  describe "URL validation" do
    test "a URL without a host raises" do
      assert_raise ArgumentError, ~r/without a host/, fn ->
        AWSAuth.sign_authorization_header(@creds, "GET", "s3.us-east-1.amazonaws.com/b/k", "s3")
      end

      assert_raise ArgumentError, ~r/without a host/, fn ->
        AWSAuth.sign_url(@creds, "GET", "s3.us-east-1.amazonaws.com/b/k", "s3")
      end
    end

    test "scheme-relative and non-HTTP URLs raise" do
      for url <- [
            "//s3.us-east-1.amazonaws.com/b/k",
            "//s3.us-east-1.amazonaws.com:443/b/k",
            "javascript://s3.us-east-1.amazonaws.com/x",
            "ftp://s3.us-east-1.amazonaws.com/b/k"
          ] do
        assert_raise ArgumentError, ~r/absolute http/, fn ->
          AWSAuth.sign_url(@creds, "GET", url, "s3")
        end

        assert_raise ArgumentError, ~r/absolute http/, fn ->
          AWSAuth.sign_authorization_header(@creds, "GET", url, "s3")
        end
      end
    end

    test "wss URLs can be presigned" do
      url =
        "wss://transcribestreaming.us-east-1.amazonaws.com:8443/stream-transcription-websocket"

      signed = AWSAuth.sign_url(@creds, "GET", url, "transcribe", timestamp: @time)
      assert String.starts_with?(signed, url <> "?")
    end

    test "the signed host is lowercased, matching botocore" do
      upper = "https://B.S3.US-EAST-1.AMAZONAWS.COM/b/k"
      lower = "https://b.s3.us-east-1.amazonaws.com/b/k"

      assert AWSAuth.sign_url(@creds, "GET", upper, "s3", timestamp: @time) ==
               AWSAuth.sign_url(@creds, "GET", lower, "s3", timestamp: @time)

      headers =
        AWSAuth.sign_authorization_header(@creds, "GET", upper, "s3",
          timestamp: @time,
          return_format: :map
        )

      assert headers["host"] == "b.s3.us-east-1.amazonaws.com"
    end

    test "positional signers validate credentials and URLs too" do
      assert_raise ArgumentError, ~r/is missing/, fn ->
        AWSAuth.sign_url("AK", nil, "GET", @url, "us-east-1", "s3")
      end

      assert_raise ArgumentError, ~r/is missing/, fn ->
        AWSAuth.sign_authorization_header("", "SK", "GET", @url, "us-east-1", "s3")
      end

      assert_raise ArgumentError, ~r/without a host/, fn ->
        AWSAuth.sign_url("AK", "SK", "GET", "s3.amazonaws.com/b/k", "us-east-1", "s3")
      end
    end

    test "presigned URLs drop userinfo" do
      signed =
        AWSAuth.sign_url(@creds, "GET", "https://user:pw@s3.us-east-1.amazonaws.com/b/k", "s3",
          timestamp: @time
        )

      assert String.starts_with?(signed, "https://s3.us-east-1.amazonaws.com/b/k?")
      refute signed =~ "user"
    end

    test "presigned URLs keep a non-default port" do
      signed =
        AWSAuth.sign_url(@creds, "GET", "http://localhost:9000/b/k", "s3", timestamp: @time)

      assert String.starts_with?(signed, "http://localhost:9000/b/k?")
    end
  end

  describe "presigned query parameters" do
    test "case variants of SigV4 parameters in the input URL are dropped" do
      url =
        @url <>
          "?x-amz-expires=604800&X-AMZ-SIGNATURE=dead&x-amz-credential=evil" <>
          "&x-amz-security-token=tok&versionId=3"

      signed = AWSAuth.sign_url(@creds, "GET", url, "s3", timestamp: @time)

      params =
        signed |> URI.parse() |> Map.fetch!(:query) |> URI.query_decoder() |> Enum.to_list()

      names = Enum.map(params, &elem(&1, 0))

      assert Enum.sort(names) ==
               Enum.sort([
                 "X-Amz-Algorithm",
                 "X-Amz-Credential",
                 "X-Amz-Date",
                 "X-Amz-Expires",
                 "X-Amz-Signature",
                 "X-Amz-SignedHeaders",
                 "versionId"
               ])

      assert {"X-Amz-Expires", "900"} in params
      refute {"X-Amz-Signature", "dead"} in params
    end
  end

  describe "presigned query parameters (encoded and remaining names)" do
    test "percent-encoded and remaining SigV4 names are dropped" do
      url =
        @url <>
          "?%78-amz-expires=604800&x-amz-algorithm=X&x-amz-date=Y" <>
          "&x-amz-signedheaders=Z&x-amz-s3session-token=T"

      signed = AWSAuth.sign_url(@creds, "GET", url, "s3", timestamp: @time)

      names =
        signed
        |> URI.parse()
        |> Map.fetch!(:query)
        |> URI.query_decoder()
        |> Enum.map(&elem(&1, 0))

      assert Enum.sort(names) ==
               Enum.sort([
                 "X-Amz-Algorithm",
                 "X-Amz-Credential",
                 "X-Amz-Date",
                 "X-Amz-Expires",
                 "X-Amz-Signature",
                 "X-Amz-SignedHeaders"
               ])
    end

    test "sign_url rejects invalid header names" do
      assert_raise ArgumentError, ~r/invalid header name/, fn ->
        AWSAuth.sign_url(@creds, "GET", @url, "s3", headers: %{"x bad" => "1"})
      end
    end
  end

  describe "header names" do
    test "names that are not RFC 7230 tokens raise" do
      for name <- ["x-bad\r\nname", "x bad", "x:bad", ""] do
        assert_raise ArgumentError, ~r/invalid header name/, fn ->
          AWSAuth.sign_authorization_header(@creds, "GET", @url, "s3", headers: %{name => "1"})
        end

        assert_raise ArgumentError, ~r/invalid header name/, fn ->
          AWSAuth.sign_authorization_header(@creds, "GET", @url, "s3", headers: [{name, "1"}])
        end
      end
    end

    test "atom and mixed-case token names are accepted" do
      headers =
        AWSAuth.sign_authorization_header(@creds, "GET", @url, "s3",
          headers: %{:"X-Amz-Meta-A" => "1", "Content-Type" => "text/plain"},
          return_format: :map
        )

      assert headers["x-amz-meta-a"] == "1"
      assert headers["content-type"] == "text/plain"
    end
  end

  describe "header value control byte validation" do
    test "refuses all C0 control bytes other than HTAB and DEL on every signing path without echoing the value" do
      disallowed_bytes = Enum.to_list(0x00..0x08) ++ Enum.to_list(0x0A..0x1F) ++ [0x7F]
      secret_marker = "HEADER-VALUE-SECRET-MARKER"

      # Exhaustively verify every disallowed byte through header signing
      for byte <- disallowed_bytes do
        bad_value = <<"v", byte, secret_marker::binary>>

        error =
          assert_raise ArgumentError, fn ->
            AWSAuth.sign_authorization_header(@creds, "PUT", @url, "s3",
              headers: %{"X-Amz-Meta-Ctrl" => bad_value},
              timestamp: @time
            )
          end

        assert Exception.message(error) =~ "x-amz-meta-ctrl"
        refute Exception.message(error) =~ secret_marker
      end

      # Verify representative injection and control payloads across every signing path
      representative_values = [
        "v\r\nx-amz-acl: public-read #{secret_marker}",
        "v\n#{secret_marker}",
        "v\r#{secret_marker}",
        "v\f#{secret_marker}",
        "v\v#{secret_marker}",
        <<"v", 0x00, secret_marker::binary>>,
        <<"v", 0x01, secret_marker::binary>>,
        <<"v", 0x7F, secret_marker::binary>>
      ]

      for bad_value <- representative_values do
        paths = [
          {"sign_authorization_header map", "x-amz-meta-t",
           fn ->
             AWSAuth.sign_authorization_header(@creds, "PUT", @url, "s3",
               headers: %{"X-Amz-Meta-T" => bad_value},
               timestamp: @time
             )
           end},
          {"sign_authorization_header list", "x-amz-meta-t",
           fn ->
             AWSAuth.sign_authorization_header(@creds, "PUT", @url, "s3",
               headers: [{"X-Amz-Meta-T", ["ok", bad_value]}],
               timestamp: @time
             )
           end},
          {"sign_authorization_header session_token", "x-amz-security-token",
           fn ->
             AWSAuth.sign_authorization_header(
               %{@creds | session_token: bad_value},
               "GET",
               @url,
               "s3",
               timestamp: @time
             )
           end},
          {"sign_url", "x-amz-meta-t",
           fn ->
             AWSAuth.sign_url(@creds, "PUT", @url, "s3",
               headers: %{"X-Amz-Meta-T" => bad_value},
               timestamp: @time
             )
           end},
          {"S3Chunked headers", "x-amz-meta-t",
           fn ->
             AWSAuth.S3Chunked.sign_request(@creds, "PUT", @url, "body",
               headers: %{"X-Amz-Meta-T" => bad_value},
               timestamp: @time
             )
           end},
          {"S3Chunked trailers", "x-amz-checksum-sha256",
           fn ->
             AWSAuth.S3Chunked.sign_request(@creds, "PUT", @url, "body",
               trailers: %{"x-amz-checksum-sha256" => bad_value},
               timestamp: @time
             )
           end},
          {"AWSAuth.Req", "x-amz-meta-t",
           fn ->
             Req.new(
               adapter: CaptureAdapter,
               method: :put,
               url: @url,
               headers: %{"x-amz-meta-t" => bad_value}
             )
             |> Req.Request.put_private(:capture_test_pid, self())
             |> AWSReq.attach(credentials: @creds, service: "s3")
             |> Req.Request.run_request()
           end}
        ]

        for {label, expected_header, call} <- paths do
          error = assert_raise ArgumentError, call
          msg = Exception.message(error)

          assert msg =~ expected_header,
                 "expected #{expected_header} in message for #{label}, got: #{msg}"

          refute msg =~ secret_marker, "leaked header value in #{label}: #{msg}"
        end
      end
    end

    test "preserves SP and HTAB whitespace-run folding in header values" do
      headers =
        AWSAuth.sign_authorization_header(@creds, "PUT", @url, "s3",
          headers: %{"x-amz-meta-ws" => " \t a   b\t\tc \t "},
          timestamp: @time,
          return_format: :map
        )

      assert headers["x-amz-meta-ws"] == "a b c"
    end
  end

  describe "event stream encoding limits" do
    test "header values over 32767 bytes raise instead of wrapping the length" do
      assert <<2, ":x", 7, 127, 255, _::binary>> =
               EventStream.encode_string_header(":x", String.duplicate("a", 32_767))

      for size <- [32_768, 65_541] do
        value = String.duplicate("a", size)

        assert_raise ArgumentError, ~r/maximum is 32767/, fn ->
          EventStream.encode_string_header(":x", value)
        end

        assert_raise ArgumentError, ~r/maximum is 32767/, fn ->
          EventStream.encode_byte_array_header(":x", value)
        end
      end
    end

    test "header names over 255 bytes or empty raise" do
      assert <<255, _::binary>> =
               EventStream.encode_string_header(String.duplicate("n", 255), "v")

      for name <- [String.duplicate("n", 256), ""] do
        assert_raise ArgumentError, ~r/header name must be/, fn ->
          EventStream.encode_string_header(name, "v")
        end

        assert_raise ArgumentError, ~r/header name must be/, fn ->
          EventStream.encode_timestamp_header(name, @time)
        end
      end
    end

    test "byte-array header names are bounded too" do
      assert_raise ArgumentError, ~r/header name must be/, fn ->
        EventStream.encode_byte_array_header(String.duplicate("n", 256), "v")
      end
    end

    test "names and string values must be valid UTF-8 binaries" do
      assert_raise ArgumentError, ~r/valid UTF-8/, fn ->
        EventStream.encode_string_header(":content-type", <<0xFF, 0xFE>>)
      end

      for name <- [<<0xFF>>, <<1::1>>, :date] do
        assert_raise ArgumentError, ~r/must be a UTF-8 string/, fn ->
          EventStream.encode_string_header(name, "v")
        end
      end

      # byte-array values are arbitrary bytes
      assert is_binary(EventStream.encode_byte_array_header(":sig", <<0xFF, 0xFE>>))
    end

    test "encode_message enforces the 128 KiB header and 24 MiB payload limits" do
      at_limit = :binary.copy(<<0>>, 128 * 1024)
      assert is_binary(EventStream.encode_message(at_limit, ""))

      assert_raise ArgumentError, ~r/headers are 131073 bytes/, fn ->
        EventStream.encode_message(at_limit <> <<0>>, "")
      end

      assert_raise ArgumentError, ~r/payload is 25165825 bytes/, fn ->
        EventStream.encode_message("", :binary.copy(<<0>>, 24 * 1024 * 1024 + 1))
      end
    end

    test "a non-UTC DateTime signs the same as the equal UTC instant" do
      pst = %DateTime{
        year: 2025,
        month: 1,
        day: 1,
        hour: 20,
        minute: 0,
        second: 0,
        microsecond: {0, 0},
        time_zone: "America/Los_Angeles",
        zone_abbr: "PST",
        utc_offset: -28_800,
        std_offset: 0
      }

      utc = ~U[2025-01-02 04:00:00Z]

      assert EventStream.sign_message(@creds, "transcribe", "00", "p", pst) ==
               EventStream.sign_message(@creds, "transcribe", "00", "p", utc)
    end
  end

  describe "Req redirects" do
    defp redirecting_request(location, opts) do
      redirect_fun = fn req ->
        if req.url.host == "b.s3.us-east-1.amazonaws.com" do
          Req.Response.new(status: 307) |> Req.Response.put_header("location", location)
        else
          Req.Response.new(status: 200)
        end
      end

      [
        adapter: CaptureAdapter,
        url: "https://b.s3.us-east-1.amazonaws.com/key",
        redirect_log_level: false
      ]
      |> Keyword.merge(opts)
      |> Req.new()
      |> Req.Request.put_private(:capture_test_pid, self())
      |> Req.Request.put_private(:capture_redirect_fun, redirect_fun)
      |> AWSReq.attach(credentials: %{@creds | session_token: "SESSION-TOKEN"}, service: "s3")
      |> Req.request!()
    end

    test "untrusted redirect strips caller-supplied x-amz-* headers" do
      redirecting_request("https://target.example/x",
        headers: %{
          "x-amz-server-side-encryption-customer-key" => "SSE-C-KEY",
          "X-Amz-Meta-Owner" => "me",
          "x-amzn-other" => "kept",
          "content-type" => "text/plain"
        }
      )

      assert_receive {:captured_request,
                      %{url: %URI{host: "b.s3.us-east-1.amazonaws.com"}} = first}

      assert Req.Request.get_header(first, "x-amz-server-side-encryption-customer-key") == [
               "SSE-C-KEY"
             ]

      assert_receive {:captured_request, %{url: %URI{host: "target.example"}} = second}

      for name <- Map.keys(second.headers) do
        refute String.starts_with?(String.downcase(name), "x-amz-"), "leaked #{name}"
      end

      assert Req.Request.get_header(second, "authorization") == []
      assert Req.Request.get_header(second, "content-type") == ["text/plain"]
      assert Req.Request.get_header(second, "x-amzn-other") == ["kept"]
    end

    test "redirect_trusted does not re-sign for a non-AWS host" do
      redirecting_request("https://target.example/x", redirect_trusted: true)

      assert_receive {:captured_request, %{url: %URI{host: "b.s3.us-east-1.amazonaws.com"}}}
      assert_receive {:captured_request, %{url: %URI{host: "target.example"}} = second}
      assert Req.Request.get_header(second, "authorization") == []
      assert Req.Request.get_header(second, "x-amz-security-token") == []
      assert Req.Request.get_header(second, "x-amz-date") == []
    end

    test "redirect_trusted re-signs for another AWS endpoint" do
      redirecting_request("https://b.s3.eu-west-1.amazonaws.com/key", redirect_trusted: true)

      assert_receive {:captured_request, %{url: %URI{host: "b.s3.us-east-1.amazonaws.com"}}}

      assert_receive {:captured_request,
                      %{url: %URI{host: "b.s3.eu-west-1.amazonaws.com"}} = second}

      assert [auth] = Req.Request.get_header(second, "authorization")
      assert auth =~ "/eu-west-1/s3/aws4_request"
    end
  end

  describe "Req trusted redirects are limited to the signed service over https" do
    test "hosts under amazonaws.com that are not the signed service are not re-signed" do
      for location <- [
            "https://ec2-54-210-1-2.compute-1.amazonaws.com/collect",
            "https://other.s3-website-us-east-1.amazonaws.com/collect",
            "https://sts.us-east-1.amazonaws.com/",
            "http://b.s3.eu-west-1.amazonaws.com/key",
            "https://s3express-x-1234567890.us-east-1.elb.amazonaws.com/obj",
            "https://s3.foo.s3-website-us-east-1.amazonaws.com/obj",
            "https://s3.abcdefghijkl.us-east-1.rds.amazonaws.com:5432/obj",
            "https://s3.s3-website-us-east-1.amazonaws.com/obj",
            "https://s3-fips.us-east-1.elb.amazonaws.com/obj",
            "https://s3.elb.amazonaws.com/obj"
          ] do
        redirecting_request(location,
          redirect_trusted: true,
          headers: %{"x-amz-server-side-encryption-customer-key" => "SSE-C-KEY"}
        )

        assert_receive {:captured_request, %{url: %URI{host: "b.s3.us-east-1.amazonaws.com"}}}
        assert_receive {:captured_request, second}
        assert URI.to_string(second.url) == location

        for name <- ["authorization", "x-amz-security-token", "x-amz-date", "host"] do
          assert Req.Request.get_header(second, name) == [], "#{name} sent to #{location}"
        end

        assert Req.Request.get_header(second, "x-amz-server-side-encryption-customer-key") == []
      end
    end

    test "redirect_trusted re-signs across documented S3 endpoint forms" do
      for {location, expected_scope_fragment} <- [
            {"https://bucket.s3.us-west-2.amazonaws.com/key", "/us-west-2/s3/aws4_request"},
            {"https://s3.us-west-2.amazonaws.com/bucket/key", "/us-west-2/s3/aws4_request"},
            {"https://bucket.s3.amazonaws.com/key", "/us-east-1/s3/aws4_request"},
            {"https://bucket.s3.dualstack.eu-west-1.amazonaws.com/key",
             "/eu-west-1/s3/aws4_request"},
            {"https://bucket.s3-fips.us-west-2.amazonaws.com/key", "/us-west-2/s3/aws4_request"},
            {"https://bucket.s3-fips.dualstack.us-west-2.amazonaws.com/key",
             "/us-west-2/s3/aws4_request"},
            {"https://ap-123456789012.s3-accesspoint.us-west-2.amazonaws.com/key",
             "/us-west-2/s3/aws4_request"},
            {"https://mfzwi23gnjvgw.mrap.accesspoint.s3-global.amazonaws.com/key",
             "/us-east-1/s3/aws4_request"},
            {"https://b--use1-az4--x-s3.s3express-use1-az4.us-east-1.amazonaws.com/key",
             "/us-east-1/s3/aws4_request"},
            {"https://s3express-control.us-west-2.amazonaws.com/", "/us-west-2/s3/aws4_request"},
            {"https://bucket.s3.cn-north-1.amazonaws.com.cn/key", "/cn-north-1/s3/aws4_request"},
            {"https://bucket.s3.us-west-2.api.aws/key", "/us-west-2/s3/aws4_request"},
            {"https://bucket.s3.cn-north-1.api.amazonwebservices.com.cn/key",
             "/cn-north-1/s3/aws4_request"}
          ] do
        redirecting_request(location, redirect_trusted: true)

        assert_receive {:captured_request, %{url: %URI{host: "b.s3.us-east-1.amazonaws.com"}}}
        assert_receive {:captured_request, second}
        assert URI.to_string(second.url) == location

        assert [auth] = Req.Request.get_header(second, "authorization")
        assert auth =~ expected_scope_fragment, "expected #{expected_scope_fragment} in #{auth}"
        assert Req.Request.get_header(second, "x-amz-security-token") == ["SESSION-TOKEN"]
      end
    end

    test "the S3 Express session token is stripped as well" do
      redirect_fun = fn req ->
        if req.url.host == "target.example" do
          Req.Response.new(status: 200)
        else
          Req.Response.new(status: 307)
          |> Req.Response.put_header("location", "https://target.example/x")
        end
      end

      Req.new(
        adapter: CaptureAdapter,
        url: "https://b--use1-az4--x-s3.s3express-use1-az4.us-east-1.amazonaws.com/key",
        redirect_log_level: false
      )
      |> Req.Request.put_private(:capture_test_pid, self())
      |> Req.Request.put_private(:capture_redirect_fun, redirect_fun)
      |> AWSReq.attach(
        credentials: %{@creds | session_token: "EXPRESS-TOKEN"},
        service: "s3express",
        auth_scheme: :s3express_session
      )
      |> Req.request!()

      assert_receive {:captured_request, first}
      assert Req.Request.get_header(first, "x-amz-s3session-token") == ["EXPRESS-TOKEN"]
      assert_receive {:captured_request, %{url: %URI{host: "target.example"}} = second}
      assert Req.Request.get_header(second, "x-amz-s3session-token") == []
    end

    test "once a redirect is untrusted, a later hop back to AWS is not re-signed" do
      redirect_fun = fn req ->
        case {req.url.host, req.url.path} do
          {"b.s3.us-east-1.amazonaws.com", "/key"} ->
            Req.Response.new(status: 307)
            |> Req.Response.put_header("location", "https://target.example/x")

          {"target.example", _path} ->
            Req.Response.new(status: 307)
            |> Req.Response.put_header("location", "https://b.s3.us-east-1.amazonaws.com/other")

          _final ->
            Req.Response.new(status: 200)
        end
      end

      Req.new(
        adapter: CaptureAdapter,
        url: "https://b.s3.us-east-1.amazonaws.com/key",
        redirect_trusted: true,
        redirect_log_level: false
      )
      |> Req.Request.put_private(:capture_test_pid, self())
      |> Req.Request.put_private(:capture_redirect_fun, redirect_fun)
      |> AWSReq.attach(credentials: %{@creds | session_token: "SESSION-TOKEN"}, service: "s3")
      |> Req.request!()

      assert_receive {:captured_request, %{url: %URI{path: "/key"}} = first}
      assert Req.Request.get_header(first, "authorization") != []
      assert_receive {:captured_request, %{url: %URI{host: "target.example"}}}
      assert_receive {:captured_request, %{url: %URI{path: "/other"}} = third}
      assert Req.Request.get_header(third, "authorization") == []
      assert Req.Request.get_header(third, "x-amz-security-token") == []
    end
  end

  describe "Req request bodies" do
    defp body_request(url, body, headers, attach_opts) do
      Req.new(
        adapter: CaptureAdapter,
        method: :put,
        url: url,
        body: body,
        headers: headers
      )
      |> Req.Request.put_private(:capture_test_pid, self())
      |> AWSReq.attach([credentials: @creds, service: "s3"] ++ attach_opts)
      |> Req.request!()
    end

    test "non-HTTPS signs in-memory bodies even with payload: :unsigned" do
      for {scheme, version, body} <- [
            {"http", :sigv4, "ab"},
            {"http", :sigv4a, ["a", [?b]]},
            {"ws", :sigv4, "ab"}
          ] do
        headers = %{"x-amz-content-sha256" => "UNSIGNED-PAYLOAD"}

        body_request("#{scheme}://localhost:9000/b/key", body, headers,
          payload: :unsigned,
          signature_version: version
        )

        assert_receive {:captured_request, request}
        assert request.body == body

        assert Req.Request.get_header(request, "x-amz-content-sha256") == [
                 "fb8e20fc2e4c3f248c60c39bd652f3c1347298bb977b8b4d5903b85055620603"
               ]

        assert [authorization] = Req.Request.get_header(request, "authorization")
        assert authorization =~ "x-amz-content-sha256"
      end
    end

    test "HTTPS honors payload: :unsigned for an in-memory body" do
      body_request("https://b.s3.us-east-1.amazonaws.com/key", "ab", %{}, payload: :unsigned)

      assert_receive {:captured_request, request}
      assert Req.Request.get_header(request, "x-amz-content-sha256") == ["UNSIGNED-PAYLOAD"]
    end

    test "https signs a streamed body as UNSIGNED-PAYLOAD" do
      stream = Stream.map(["a", "b"], & &1)

      body_request(
        "https://b.s3.us-east-1.amazonaws.com/key",
        stream,
        %{"content-length" => "2"},
        []
      )

      assert_receive {:captured_request, request}
      assert Req.Request.get_header(request, "x-amz-content-sha256") == ["UNSIGNED-PAYLOAD"]
    end

    test "plain HTTP sends a stream with explicit payload: :unsigned" do
      stream = Stream.map(["a", "b"], & &1)
      url = "http://localhost:9000/b/key"
      headers = %{"content-length" => "2"}

      body_request(url, stream, headers, payload: :unsigned)
      assert_receive {:captured_request, request}
      assert request.body == stream
      assert Req.Request.get_header(request, "x-amz-content-sha256") == ["UNSIGNED-PAYLOAD"]

      body_request(url, stream, Map.put(headers, "x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
        payload: :unsigned,
        apply_checksum_header: false
      )

      assert_receive {:captured_request, request}
      assert Req.Request.get_header(request, "x-amz-content-sha256") == ["UNSIGNED-PAYLOAD"]
    end

    test "plain HTTP rejects a stream before reading or sending it without payload: :unsigned" do
      stream =
        Stream.map(["ab"], fn chunk ->
          send(self(), :read_body)
          chunk
        end)

      assert_raise ArgumentError,
                   ~r/pass payload: :unsigned to send the body unsigned, or use AWSAuth.S3Chunked to sign it chunk by chunk/,
                   fn ->
                     body_request(
                       "http://localhost:9000/b/key",
                       stream,
                       %{"content-length" => "2"},
                       []
                     )
                   end

      refute_received :read_body
      refute_received {:captured_request, _}
    end
  end

  describe "non-HTTPS authorization header payloads" do
    test "accepts :unsigned when the direct API has no body to hash" do
      signed =
        AWSAuth.sign_authorization_header(@creds, "PUT", "http://localhost:9000/b/key", "s3",
          payload: :unsigned,
          apply_checksum_header: true,
          return_format: :map,
          timestamp: @time
        )

      assert signed["x-amz-content-sha256"] == "UNSIGNED-PAYLOAD"
    end

    test "discards a stale UNSIGNED-PAYLOAD checksum and signs the supplied body" do
      url = "http://localhost:9000/b/key"

      for apply_checksum_header <- [true, false] do
        opts = [
          apply_checksum_header: apply_checksum_header,
          payload: "ab",
          return_format: :map,
          timestamp: @time
        ]

        expected = AWSAuth.sign_authorization_header(@creds, "PUT", url, "s3", opts)

        assert AWSAuth.sign_authorization_header(
                 @creds,
                 "PUT",
                 url,
                 "s3",
                 Keyword.put(opts, :headers, %{"X-Amz-Content-Sha256" => "UNSIGNED-PAYLOAD"})
               ) == expected
      end
    end
  end
end
