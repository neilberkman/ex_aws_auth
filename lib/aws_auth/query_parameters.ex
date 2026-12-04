defmodule AWSAuth.QueryParameters do
  @moduledoc false

  # Query parameters this module generates. Any spelling of these already in the
  # caller's URL is dropped (case-insensitively) so the presigned URL carries
  # exactly one of each.
  @sigv4_params [
    "x-amz-algorithm",
    "x-amz-credential",
    "x-amz-date",
    "x-amz-expires",
    "x-amz-signedheaders",
    "x-amz-signature",
    "x-amz-region-set",
    "x-amz-security-token",
    "x-amz-s3session-token"
  ]

  # http://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
  def sign(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers,
        request_time,
        payload,
        session_token \\ nil,
        opts \\ []
      ) do
    AWSAuth.Utils.validate_credentials!(access_key, secret_key)
    uri = URI.parse(url)
    AWSAuth.Utils.validate_host!(uri)

    http_method = String.upcase(http_method)
    region = String.downcase(region)
    service = to_string(service)

    unsigned_headers = Keyword.get(opts, :unsigned_headers, [])
    expires_in = opts |> Keyword.get(:expires_in, 900) |> normalize_expires_in!()
    uri_escape_path = resolve_uri_escape_path(opts, service)

    signature_version =
      opts |> Keyword.get(:signature_version, :sigv4) |> AWSAuth.Signature.normalize_version!()

    headers =
      headers
      |> AWSAuth.Utils.normalize_headers()
      |> Map.drop(["x-amz-security-token", "x-amz-s3session-token"])
      |> drop_region_set_header(signature_version)
      |> Map.put_new("host", AWSAuth.Utils.host_header(uri))

    {to_sign, _passthrough} = AWSAuth.Utils.split_unsigned_headers(headers, unsigned_headers)

    amz_date = AWSAuth.Utils.format_time(request_time)
    date = AWSAuth.Utils.format_date(request_time)

    scope = AWSAuth.Signature.credential_scope(signature_version, date, region, service)
    algorithm = AWSAuth.Signature.algorithm(signature_version)

    params =
      case uri.query do
        nil ->
          []

        _ ->
          uri.query
          |> URI.query_decoder()
          |> Enum.reject(fn {key, _value} ->
            String.downcase(key, :ascii) in @sigv4_params
          end)
      end

    params =
      params
      |> put_param("X-Amz-Algorithm", algorithm)
      |> put_param("X-Amz-Credential", "#{access_key}/#{scope}")
      |> put_param("X-Amz-Date", amz_date)
      |> put_param("X-Amz-Expires", to_string(expires_in))
      |> put_param("X-Amz-SignedHeaders", AWSAuth.Utils.signed_headers(to_sign))

    params = put_region_set(params, signature_version, opts[:region_set], region)

    s3express_session =
      Keyword.get(opts, :auth_scheme) == :s3express_session or
        Keyword.get(opts, :s3express_session, false) == true

    token_param =
      if s3express_session,
        do: "X-Amz-S3session-Token",
        else: "X-Amz-Security-Token"

    params =
      if session_token do
        put_param(params, token_param, session_token)
      else
        params
      end

    hashed_payload =
      if AWSAuth.Utils.s3_family?(service),
        do: :unsigned,
        else: AWSAuth.Utils.hash_sha256(payload)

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

    params = put_param(params, "X-Amz-Signature", signature)
    query_string = AWSAuth.Utils.canonical_query_string(params)

    # Built from host and port, not `uri.authority`, so userinfo never reaches
    # the presigned URL and the authority matches the signed `host`.
    "#{uri.scheme}://#{AWSAuth.Utils.host_header(uri)}#{uri.path || "/"}?#{query_string}"
  end

  defp resolve_uri_escape_path(opts, service) do
    case Keyword.fetch(opts, :uri_escape_path) do
      {:ok, value} when is_boolean(value) -> value
      _ -> not AWSAuth.Utils.s3_family?(service)
    end
  end

  defp put_param(params, key, value) do
    [{key, value} | Enum.reject(params, fn {existing_key, _value} -> existing_key == key end)]
  end

  defp put_region_set(params, :sigv4, _region_set, _region), do: params

  defp put_region_set(params, :sigv4a, region_set, region) do
    value = AWSAuth.Signature.normalize_region_set!(region_set, region)
    put_param(params, "X-Amz-Region-Set", value)
  end

  defp drop_region_set_header(headers, :sigv4), do: headers
  defp drop_region_set_header(headers, :sigv4a), do: Map.delete(headers, "x-amz-region-set")

  defp normalize_expires_in!(expires_in)
       when is_integer(expires_in) and expires_in >= 1 and expires_in <= 604_800, do: expires_in

  defp normalize_expires_in!(expires_in) when is_binary(expires_in) do
    case Integer.parse(expires_in) do
      {value, ""} -> normalize_expires_in!(value)
      _other -> invalid_expires_in!(expires_in)
    end
  end

  defp normalize_expires_in!(expires_in), do: invalid_expires_in!(expires_in)

  defp invalid_expires_in!(expires_in) do
    raise ArgumentError,
          ":expires_in must be an integer between 1 and 604800 seconds, got: #{inspect(expires_in)}"
  end
end
