defmodule AWSAuth.AuthorizationHeader do
  @moduledoc false

  # http://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-auth-using-authorization-header.html
  def sign(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        payload,
        headers,
        request_time,
        session_token \\ nil,
        opts \\ []
      ) do
    AWSAuth.Utils.validate_credentials!(access_key, secret_key)
    uri = URI.parse(url)
    AWSAuth.Utils.validate_host!(uri)

    params =
      case uri.query do
        nil -> []
        query -> Enum.to_list(URI.query_decoder(query))
      end

    http_method = String.upcase(http_method)
    region = String.downcase(region)
    service = to_string(service)

    unsigned_headers = Keyword.get(opts, :unsigned_headers, [])
    uri_escape_path = resolve_uri_escape_path(opts, service)
    apply_checksum_header = Keyword.get(opts, :apply_checksum_header, true)

    signature_version =
      opts |> Keyword.get(:signature_version, :sigv4) |> AWSAuth.Signature.normalize_version!()

    headers =
      headers
      |> AWSAuth.Utils.normalize_headers()
      |> Map.drop(["x-amz-security-token", "x-amz-s3session-token"])
      |> Map.put_new("host", AWSAuth.Utils.host_header(uri))

    s3express_session =
      Keyword.get(opts, :auth_scheme) == :s3express_session or
        Keyword.get(opts, :s3express_session, false) == true

    token_header =
      if s3express_session,
        do: "x-amz-s3session-token",
        else: "x-amz-security-token"

    headers =
      if session_token do
        Map.put(
          headers,
          token_header,
          AWSAuth.Utils.normalize_header_value(session_token)
        )
      else
        headers
      end

    headers = put_region_set(headers, signature_version, opts[:region_set], region)

    hashed_payload = hashed_payload(payload, signature_version)

    headers =
      if apply_checksum_header do
        checksum_value =
          if hashed_payload == :unsigned, do: "UNSIGNED-PAYLOAD", else: hashed_payload

        Map.put_new(headers, "x-amz-content-sha256", checksum_value)
      else
        headers
      end

    amz_date = AWSAuth.Utils.format_time(request_time)
    date = AWSAuth.Utils.format_date(request_time)

    headers = Map.put_new(headers, "x-amz-date", amz_date)

    {to_sign, passthrough} = AWSAuth.Utils.split_unsigned_headers(headers, unsigned_headers)

    scope = AWSAuth.Signature.credential_scope(signature_version, date, region, service)
    algorithm = AWSAuth.Signature.algorithm(signature_version)

    string_to_sign =
      AWSAuth.Utils.build_canonical_request(
        http_method,
        uri.path || "/",
        params,
        to_sign,
        hashed_payload,
        uri_escape_path
      )
      |> AWSAuth.Utils.build_string_to_sign(amz_date, scope, algorithm)

    signature =
      AWSAuth.Signature.request_signature(
        signature_version,
        access_key,
        secret_key,
        date,
        region,
        service,
        string_to_sign
      )

    signed_headers = AWSAuth.Utils.signed_headers(to_sign)

    auth_header =
      "#{algorithm} Credential=#{access_key}/#{scope},SignedHeaders=#{signed_headers},Signature=#{signature}"

    to_sign
    |> Map.merge(passthrough)
    |> Map.put("authorization", auth_header)
    |> Map.to_list()
  end

  defp resolve_uri_escape_path(opts, service) do
    case Keyword.fetch(opts, :uri_escape_path) do
      {:ok, value} when is_boolean(value) -> value
      _ -> not AWSAuth.Utils.s3_family?(service)
    end
  end

  defp put_region_set(headers, :sigv4, _region_set, _region), do: headers

  defp put_region_set(headers, :sigv4a, region_set, region) do
    Map.put(
      headers,
      "x-amz-region-set",
      AWSAuth.Signature.normalize_region_set!(region_set, region)
    )
  end

  defp hashed_payload(:unsigned, _signature_version), do: :unsigned

  defp hashed_payload(:streaming_events, :sigv4), do: "STREAMING-AWS4-HMAC-SHA256-EVENTS"

  defp hashed_payload(:streaming_events, :sigv4a) do
    raise ArgumentError, "SigV4a event-stream signing is not supported"
  end

  defp hashed_payload(:streaming, signature_version),
    do: AWSAuth.Signature.streaming_payload_value(signature_version, false)

  defp hashed_payload(:streaming_trailer, signature_version),
    do: AWSAuth.Signature.streaming_payload_value(signature_version, true)

  defp hashed_payload(payload, _signature_version), do: AWSAuth.Utils.hash_sha256(payload)
end
