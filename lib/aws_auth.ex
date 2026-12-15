defmodule AWSAuth do
  @moduledoc """
  Signs URLs or authentication headers for use with AWS requests using
  Signature Version 4 or 4A.

  ## Usage

  ### With Req plugin

  ```elixir
  creds = AWSAuth.Credentials.from_env()

  Req.new(url: url, method: :post, body: body)
  |> AWSAuth.Req.attach(credentials: creds, service: "bedrock")
  |> Req.request()
  ```

  ### With `AWSAuth.Credentials` struct

  ```elixir
  creds = %AWSAuth.Credentials{
    access_key_id: access_key,
    secret_access_key: secret_key,
    session_token: session_token,
    region: "us-east-1"
  }

  # Or load from environment
  creds = AWSAuth.Credentials.from_env()

  AWSAuth.sign_authorization_header(
    creds,
    "POST",
    url,
    "bedrock",
    headers: headers,
    payload: body
  )
  ```

  ### Positional API

  ```elixir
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
  ```
  """

  alias AWSAuth.Credentials

  @doc """
  Resolves the AWS signing region using the precedence:
  `explicit` > region detected from `url` > `credentials.region` > `"us-east-1"`.
  """
  @spec resolve_region(String.t() | nil, String.t() | URI.t(), Credentials.t() | nil) ::
          String.t()
  def resolve_region(explicit, url, credentials \\ nil) do
    {_detected_service, detected_region} = AWSAuth.Utils.parse_aws_url(to_string(url))
    cred_region = if credentials, do: credentials.region
    explicit || detected_region || cred_region || "us-east-1"
  end

  @doc """
  Signs a URL using AWS Signature V4 or 4A with a Credentials struct.

  This is a convenience overload that accepts an `AWSAuth.Credentials` struct.
  For S3-family services, the URL path is signed as given (not percent-encoded once), so pass the path already percent-encoded.
  URL fragments are omitted from the signed path (including when a hand-built `%URI{}` carries a fragment or a literal `#` in `:path`).
  Existing query parameters are decoded and re-encoded into the presigned URL (`+` in the wire query is signed as a space; send `%2B` for a literal plus).

  ## Parameters

    * `credentials` - `AWSAuth.Credentials` struct with AWS credentials
    * `http_method` - HTTP method as string ("GET", "POST", etc)
    * `url` - The AWS URL to sign
    * `service` - AWS service name (e.g., "s3", "bedrock"). Can be `nil` to auto-detect from URL.
    * `opts` - Keyword list of options:
      * `:headers` - Request headers (default: `%{}`)
      * `:payload` - Request body (default: `""`) or `:unsigned` for streaming
      * `:timestamp` - `NaiveDateTime` for signing (default: current time)
      * `:region` - Override region. SigV4 otherwise resolves URL, credentials,
        then `"us-east-1"`; SigV4a uses URL or credentials without inventing a
        fallback region.
      * `:expires_in` - Expiration time in seconds for presigned URLs (default: 900, max: 604800)
      * `:uri_escape_path` - Enable/disable URI path escaping (default: `false` for S3-family services, `true` otherwise)
      * `:unsigned_headers` - List of header names to exclude from signing (default: `[]`)
      * `:signature_version` - `:sigv4` (default) or `:sigv4a`
      * `:region_set` - SigV4a region set string/list, including wildcards.
        Precedence: explicit `:region_set` option > existing canonicalized
        `x-amz-region-set` header > `"*"` for S3 Multi-Region Access Point
        (`*.accesspoint.s3-global...`) hosts > resolved region (explicit `:region`,
        URL region, or `credentials.region`), raising `ArgumentError` if none is
        available.
        A caller-provided region-set header is trusted signing input; set this
        option explicitly when application configuration must take precedence.
      * `:auth_scheme` - Authentication scheme (`:sigv4` or `:s3express_session`; when `:s3express_session`, emits `X-Amz-S3session-Token` instead of `X-Amz-Security-Token`, default: `:sigv4`)

  ## Examples

      creds = AWSAuth.Credentials.from_env()
      signed_url = AWSAuth.sign_url(creds, "GET", url, "s3")

      # Auto-detect service and region from URL
      signed_url = AWSAuth.sign_url(creds, "GET", "https://s3.us-west-2.amazonaws.com/bucket/key", nil)

      # Custom expiration (1 hour)
      signed_url = AWSAuth.sign_url(creds, "GET", url, "s3", expires_in: 3600)
  """
  def sign_url(credentials, http_method, url, service, opts \\ [])

  def sign_url(%Credentials{} = creds, http_method, url, service, opts) do
    headers = Keyword.get(opts, :headers, %{})
    payload = Keyword.get(opts, :payload, "")
    timestamp = Keyword.get(opts, :timestamp, current_time())

    signature_version =
      opts |> Keyword.get(:signature_version, :sigv4) |> AWSAuth.Signature.normalize_version!()

    {detected_service, _detected_region} = AWSAuth.Utils.parse_aws_url(url)
    service = resolve_service!(service || detected_service, url)
    region = resolve_signing_region(signature_version, Keyword.get(opts, :region), url, creds)

    query_opts =
      [
        expires_in: Keyword.get(opts, :expires_in, 900),
        unsigned_headers: Keyword.get(opts, :unsigned_headers, [])
      ] ++
        Keyword.take(opts, [
          :uri_escape_path,
          :auth_scheme,
          :s3express_session,
          :signature_version,
          :region_set
        ])

    sign_url(
      creds.access_key_id,
      creds.secret_access_key,
      http_method,
      url,
      region,
      service,
      headers,
      timestamp,
      payload,
      creds.session_token,
      query_opts
    )
  end

  def sign_url(_credentials, _http_method, _url, _service, _opts) do
    raise ArgumentError, "expected credentials to be an %AWSAuth.Credentials{} struct"
  end

  @doc """
  `AWSAuth.sign_url(access_key, secret_key, http_method, url, region, service, headers, request_time, payload, session_token)`

  For S3-family services, the URL path is signed as given (not percent-encoded once), so pass the path already percent-encoded.
  URL fragments are omitted from the signed path (including when a hand-built `%URI{}` carries a fragment or a literal `#` in `:path`).
  Existing query parameters are decoded and re-encoded into the presigned URL (`+` in the wire query is signed as a space; send `%2B` for a literal plus).

  `access_key`: Your AWS Access key

  `secret_key`: Your AWS secret key

  `http_method`: "GET","POST","PUT","DELETE", etc

  `url`: The AWS url you want to sign

  `region`: The AWS name for the region you want to access (i.e. us-east-1). Check [here](http://docs.aws.amazon.com/general/latest/gr/rande.html) for the region names

  `service`: The AWS service you are trying to access (i.e. s3). Check the url above for names as well.

  `headers` (optional. defaults to `Map.new`): The headers that will be used in the request. Used for signing the request.
  For signing, host is the only one required unless using any other x-amx-* headers.
  If host is present here, it will override using the host in the url to attempt signing.
  If only the host is needed, then you don't have to supply it and the host from the url will be used.

  `request_time` (optional): NaiveDateTime for the request timestamp. Defaults to current time.

  `payload` (optional. defaults to `""`): The contents of the payload if there is one.

  `session_token` (optional. defaults to `nil`): AWS session token for temporary credentials (from STS).
  When provided, adds the X-Amz-Security-Token header to the signed request.
  """
  def sign_url(access_key, secret_key, http_method, url, region, service) do
    sign_url(access_key, secret_key, http_method, url, region, service, Map.new())
  end

  def sign_url(access_key, secret_key, http_method, url, region, service, headers) do
    sign_url(access_key, secret_key, http_method, url, region, service, headers, current_time())
  end

  def sign_url(access_key, secret_key, http_method, url, region, service, headers, request_time) do
    sign_url(access_key, secret_key, http_method, url, region, service, headers, request_time, "")
  end

  def sign_url(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers,
        request_time,
        payload
      ) do
    sign_url(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      headers,
      request_time,
      payload,
      nil,
      []
    )
  end

  def sign_url(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers,
        request_time,
        payload,
        session_token
      ) do
    sign_url(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      headers,
      request_time,
      payload,
      session_token,
      []
    )
  end

  def sign_url(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers,
        request_time,
        payload,
        session_token,
        opts
      ) do
    AWSAuth.QueryParameters.sign(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      headers,
      request_time,
      payload,
      session_token,
      opts
    )
  end

  @doc """
  Signs request headers using AWS Signature V4 or 4A with a Credentials struct.

  This is a convenience overload that accepts an `AWSAuth.Credentials` struct.
  For S3-family services, the URL path is signed as given (not percent-encoded once), so pass the path already percent-encoded.
  URL fragments are omitted from the signed path (including when a hand-built `%URI{}` carries a fragment or a literal `#` in `:path`).
  `+` in the wire query is signed as a space; send `%2B` for a literal plus.

  ## Parameters

    * `credentials` - `AWSAuth.Credentials` struct with AWS credentials
    * `http_method` - HTTP method as string ("GET", "POST", etc)
    * `url` - The AWS URL to sign
    * `service` - AWS service name (e.g., "s3", "bedrock"). Can be `nil` to auto-detect from URL.
    * `opts` - Keyword list of options:
      * `:headers` - Request headers as map or `{name, value}` list (default: `%{}`)
      * `:payload` - Request body (default: `""`), `:unsigned` for unsigned
        uploads, or `:streaming_events` to seed an event-stream request
        (`x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-EVENTS`; see `AWSAuth.EventStream`)
      * `:timestamp` - `NaiveDateTime` for signing (default: current time)
      * `:region` - Override region. SigV4 otherwise resolves URL, credentials,
        then `"us-east-1"`; SigV4a uses URL or credentials without inventing a
        fallback region.
      * `:return_format` - Return format (`:list`, `:map`, `:req`) (default: `:list`)
      * `:unsigned_headers` - List of header names to exclude from signing (default: `[]`)
      * `:uri_escape_path` - Enable/disable URI path escaping (default: `false` for S3-family services, `true` otherwise)
      * `:apply_checksum_header` - Include x-amz-content-sha256 header (default: `true`)
      * `:signature_version` - `:sigv4` (default) or `:sigv4a`
      * `:region_set` - SigV4a region set string/list, including wildcards.
        Precedence: explicit `:region_set` option > existing canonicalized
        `x-amz-region-set` header > `"*"` for S3 Multi-Region Access Point
        (`*.accesspoint.s3-global...`) hosts > resolved region (explicit `:region`,
        URL region, or `credentials.region`), raising `ArgumentError` if none is
        available.
        A caller-provided region-set header is trusted signing input; set this
        option explicitly when application configuration must take precedence.
      * `:auth_scheme` - Authentication scheme (`:sigv4` or `:s3express_session`; when `:s3express_session`, emits `x-amz-s3session-token` instead of `x-amz-security-token`, default: `:sigv4`)

  ## Return Formats

    * `:list` - (default) Returns list of tuples `[{"header", "value"}]`
    * `:map` - Returns map `%{"header" => "value"}`
    * `:req` - Returns Req-compatible map `%{"header" => ["value"]}`

  ## Examples

      creds = AWSAuth.Credentials.from_env()

      # Returns list of tuples (default)
      headers = AWSAuth.sign_authorization_header(creds, "POST", url, "bedrock", headers: %{}, payload: body)
      # => [{"authorization", "AWS4-HMAC-SHA256 ..."}, {"x-amz-date", "..."}]

      # Auto-detect service and region
      headers = AWSAuth.sign_authorization_header(creds, "POST", "https://bedrock-runtime.us-east-1.amazonaws.com/...", nil, payload: body)

      # Unsigned payload for streaming
      headers = AWSAuth.sign_authorization_header(creds, "PUT", url, "s3", payload: :unsigned)

      # Return as map
      headers = AWSAuth.sign_authorization_header(
        creds,
        "POST",
        url,
        "bedrock",
        headers: %{"content-type" => "application/json"},
        payload: body,
        return_format: :map
      )
      # => %{"authorization" => "AWS4-HMAC-SHA256 ...", "x-amz-date" => "..."}
  """
  def sign_authorization_header(credentials, http_method, url, service, opts \\ [])

  def sign_authorization_header(%Credentials{} = creds, http_method, url, service, opts)
      when is_list(opts) do
    headers = Keyword.get(opts, :headers, %{})
    payload = Keyword.get(opts, :payload, "")
    timestamp = Keyword.get(opts, :timestamp, current_time())
    return_format = Keyword.get(opts, :return_format, :list)

    signature_version =
      opts |> Keyword.get(:signature_version, :sigv4) |> AWSAuth.Signature.normalize_version!()

    {detected_service, _detected_region} = AWSAuth.Utils.parse_aws_url(url)
    service = resolve_service!(service || detected_service, url)
    region = resolve_signing_region(signature_version, Keyword.get(opts, :region), url, creds)

    signing_opts =
      [
        unsigned_headers: Keyword.get(opts, :unsigned_headers, []),
        apply_checksum_header: Keyword.get(opts, :apply_checksum_header, true)
      ] ++
        Keyword.take(opts, [
          :uri_escape_path,
          :auth_scheme,
          :s3express_session,
          :signature_version,
          :region_set
        ])

    signed_headers =
      sign_authorization_header(
        creds.access_key_id,
        creds.secret_access_key,
        http_method,
        url,
        region,
        service,
        headers,
        payload,
        timestamp,
        creds.session_token,
        signing_opts
      )

    format_headers(signed_headers, return_format)
  end

  def sign_authorization_header(credentials, _http_method, _url, _service, _opts)
      when not is_struct(credentials, Credentials) do
    raise ArgumentError, "expected credentials to be an %AWSAuth.Credentials{} struct"
  end

  @doc """
  `AWSAuth.sign_authorization_header(access_key, secret_key, http_method, url, region, service, headers, payload, request_time, session_token)`

  For S3-family services, the URL path is signed as given (not percent-encoded once), so pass the path already percent-encoded.
  URL fragments are omitted from the signed path (including when a hand-built `%URI{}` carries a fragment or a literal `#` in `:path`).
  `+` in the wire query is signed as a space; send `%2B` for a literal plus.

  `access_key`: Your AWS Access key

  `secret_key`: Your AWS secret key

  `http_method`: "GET","POST","PUT","DELETE", etc

  `url`: The AWS url you want to sign

  `region`: The AWS name for the region you want to access (i.e. us-east-1). Check [here](http://docs.aws.amazon.com/general/latest/gr/rande.html) for the region names

  `service`: The AWS service you are trying to access (i.e. s3). Check the url above for names as well.

  `headers` (optional. defaults to `Map.new`): The headers that will be used in the request. Used for signing the request.
  For signing, host is the only one required unless using any other x-amx-* headers.
  If host is present here, it will override using the host in the url to attempt signing.
  A caller-supplied x-amz-content-sha256 header overrides the generated checksum.
  For non-HTTPS URLs, the signer discards an `UNSIGNED-PAYLOAD` value unless
  the caller passes `payload: :unsigned`.
  If only the host and x-amz-content-sha256 headers are needed, then you don't have to supply it and the host from the url will be used and
  the payload will be hashed to get the x-amz-content-sha256 header.

  `payload` (optional. defaults to `""`): The contents of the payload if there is one.
  Pass `:unsigned` to omit the payload hash. Over plain HTTP, an unsigned payload
  has no integrity protection. If you hold the body in memory, pass it as the payload.

  `request_time` (optional): NaiveDateTime for the request timestamp. Defaults to current time.

  `session_token` (optional. defaults to `nil`): AWS session token for temporary credentials (from STS).
  When provided, adds the X-Amz-Security-Token header to the signed request.
  """
  def sign_authorization_header(access_key, secret_key, http_method, url, region, service) do
    sign_authorization_header(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      Map.new()
    )
  end

  def sign_authorization_header(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers
      ) do
    sign_authorization_header(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      headers,
      ""
    )
  end

  def sign_authorization_header(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers,
        payload
      ) do
    sign_authorization_header(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      headers,
      payload,
      current_time()
    )
  end

  def sign_authorization_header(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers,
        payload,
        request_time
      ) do
    sign_authorization_header(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      headers,
      payload,
      request_time,
      nil,
      []
    )
  end

  def sign_authorization_header(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers,
        payload,
        request_time,
        session_token
      ) do
    sign_authorization_header(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      headers,
      payload,
      request_time,
      session_token,
      []
    )
  end

  def sign_authorization_header(
        access_key,
        secret_key,
        http_method,
        url,
        region,
        service,
        headers,
        payload,
        request_time,
        session_token,
        opts
      ) do
    AWSAuth.AuthorizationHeader.sign(
      access_key,
      secret_key,
      http_method,
      url,
      region,
      service,
      payload,
      headers,
      request_time,
      session_token,
      opts
    )
  end

  defp resolve_signing_region(:sigv4, explicit, url, credentials) do
    resolve_region(explicit, url, credentials)
  end

  defp resolve_signing_region(:sigv4a, explicit, url, credentials) do
    if not is_nil(explicit) and not is_binary(explicit) do
      raise ArgumentError, ":region must be a string or nil, got: #{inspect(explicit)}"
    end

    {_detected_service, detected_region} = AWSAuth.Utils.parse_aws_url(to_string(url))
    cred_region = if credentials, do: credentials.region

    non_empty_region(explicit) || non_empty_region(detected_region) ||
      non_empty_region(cred_region)
  end

  defp non_empty_region(region) when is_binary(region) and region != "", do: region
  defp non_empty_region(_region), do: nil

  defp format_headers(headers, :list), do: headers
  defp format_headers(headers, :map), do: Map.new(headers)
  defp format_headers(headers, :req), do: Map.new(headers, fn {k, v} -> {k, [v]} end)

  defp resolve_service!(service, _url) when is_binary(service) and service != "", do: service

  defp resolve_service!(_service, url) do
    raise ArgumentError,
          "could not detect an AWS service from #{inspect(url)}; pass the service explicitly"
  end

  defp current_time do
    DateTime.utc_now() |> DateTime.to_naive()
  end
end
