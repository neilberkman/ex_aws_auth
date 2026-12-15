defmodule AWSAuth.Utils do
  @moduledoc false

  @s3_signing_names ["s3", "s3-outposts", "s3-object-lambda", "s3express"]
  @default_unsigned_headers [
    "baggage",
    "connection",
    "expect",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "traceparent",
    "tracestate",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "x-amzn-trace-id"
  ]

  @doc """
  Returns `true` if `service` uses S3-family canonical path rules (no extra
  percent-encoding and no dot-segment normalization).
  """
  def s3_family?(service) when is_binary(service) do
    String.downcase(service, :ascii) in @s3_signing_names
  end

  def s3_family?(_service), do: false

  @doc false
  def s3express_session?(opts) when is_list(opts) do
    Keyword.get(opts, :auth_scheme) == :s3express_session or
      Keyword.get(opts, :s3express_session, false) == true
  end

  @doc false
  def session_token_header(opts) when is_list(opts) do
    if s3express_session?(opts), do: "x-amz-s3session-token", else: "x-amz-security-token"
  end

  @doc false
  def session_token_param(opts) when is_list(opts) do
    if s3express_session?(opts), do: "X-Amz-S3session-Token", else: "X-Amz-Security-Token"
  end

  @doc """
  Returns `true` if `host` is an AWS S3 Multi-Region Access Point (MRAP)
  endpoint hostname (`<alias>.accesspoint.s3-global...`).
  """
  def s3_mrap_host?(host) when is_binary(host) do
    host =
      host
      |> strip_host_port()
      |> String.downcase(:ascii)

    case aws_endpoint_parts(String.split(host, ".")) do
      {:ok, _partition, parts} -> mrap_endpoint_parts?(parts)
      :error -> false
    end
  end

  def s3_mrap_host?(_host), do: false

  defp mrap_endpoint_parts?(parts) do
    case Enum.reverse(parts) do
      ["s3-global", "accesspoint", _alias_label | _rest] ->
        Enum.all?(parts, &dns_label?/1)

      ["dualstack", "s3-global", "accesspoint", _alias_label | _rest] ->
        Enum.all?(parts, &dns_label?/1)

      _other ->
        false
    end
  end

  defp dns_label?(label) do
    byte_size(label) <= 63 and
      Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/, label)
  end

  defp strip_host_port(host) do
    if String.starts_with?(host, "[") do
      host
    else
      Regex.replace(~r/:\d+\z/, host, "")
    end
  end

  @doc """
  Normalizes caller headers into a map with lowercase (`:ascii`) keys and
  whitespace-normalized values.

  Accepts a map or a list of `{name, value}` tuples; `value` may be a binary or
  a list of binaries (Req format). Case-insensitive duplicate header names in a
  map with identical normalized values collapse to a single entry, and raise
  `ArgumentError` when their values differ. List inputs and list-valued entries
  preserve every value in order and comma-join them (`"a,b"`, `"a,a"`).
  """
  def normalize_headers(headers) when is_map(headers) do
    headers
    |> Enum.map(fn {key, value} ->
      name = normalize_header_name!(key)
      {name, normalize_entry_value(value, name)}
    end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Map.new(fn {name, values} ->
      case Enum.uniq(values) do
        [single] ->
          {name, single}

        _multiple ->
          raise ArgumentError,
                "case-insensitive header collision with different values for #{inspect(name)}"
      end
    end)
  end

  def normalize_headers(headers) when is_list(headers) do
    headers
    |> Enum.map(fn {key, value} ->
      name = normalize_header_name!(key)
      {name, normalize_entry_value(value, name)}
    end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Map.new(fn {name, values} -> {name, Enum.join(values, ",")} end)
  end

  # RFC 7230 `token`: the only bytes allowed in a header field name.
  @header_name_regex ~r/\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/

  defp normalize_header_name!(name) do
    name = to_string(name)

    if !Regex.match?(@header_name_regex, name) do
      raise ArgumentError, "invalid header name: #{inspect(name)}"
    end

    String.downcase(name, :ascii)
  end

  @doc """
  Raises `ArgumentError` unless `access_key` and `secret_key` are non-empty
  binaries and `access_key` contains only valid credential bytes. The message
  never includes either value.
  """
  def validate_credentials!(access_key, secret_key) do
    if !(is_binary(access_key) and access_key != "") do
      raise ArgumentError, "AWS access key ID is missing; expected a non-empty string"
    end

    validate_signing_field!(access_key, :access_key_id)
    validate_secret_key!(secret_key)
  end

  @doc """
  Raises `ArgumentError` unless `value` is a non-empty binary of printable ASCII
  bytes (`0x21..0x7E`) without `"/"` or `","`.
  The message names the field and does not echo the value.
  """
  def validate_signing_field!(value, field) when field in [:region, :service, :access_key_id] do
    disallowed = [?/, ?,]

    valid? =
      is_binary(value) and
        value != "" and
        not Enum.any?(:binary.bin_to_list(value), fn byte ->
          byte not in 0x21..0x7E or byte in disallowed
        end)

    if !valid? do
      raise ArgumentError, invalid_signing_field_message(field)
    end

    value
  end

  defp invalid_signing_field_message(:access_key_id) do
    "AWS access key ID must contain only printable ASCII characters without whitespace, \"/\", or \",\""
  end

  defp invalid_signing_field_message(:region) do
    "AWS region must be a non-empty string of printable ASCII characters without whitespace, \"/\", or \",\""
  end

  defp invalid_signing_field_message(:service) do
    "AWS service must be a non-empty string of printable ASCII characters without whitespace, \"/\", or \",\""
  end

  @doc """
  Raises `ArgumentError` unless `secret_key` is a non-empty binary. The message
  never includes the value.
  """
  def validate_secret_key!(secret_key) do
    if !(is_binary(secret_key) and secret_key != "") do
      raise ArgumentError, "AWS secret access key is missing; expected a non-empty string"
    end

    :ok
  end

  @doc """
  Raises `ArgumentError` unless `session_token` is `nil` or a binary. The
  message never includes the value.
  """
  def validate_session_token!(nil), do: :ok
  def validate_session_token!(token) when is_binary(token), do: :ok

  def validate_session_token!(_other) do
    raise ArgumentError, "AWS session token must be a string or nil"
  end

  @doc """
  Validates a keyword list of options against `schema` (a list of allowed atom
  keys or `{key, default}` pairs) without including option values in error
  messages.

  Raises `ArgumentError` naming only unknown or duplicated keys, or a fixed
  message if `opts` is not a keyword list.
  """
  def validate_options!(opts, schema) when is_list(opts) and is_list(schema) do
    if !Keyword.keyword?(opts) do
      raise ArgumentError, "expected options to be a keyword list"
    end

    allowed_keys =
      Enum.map(schema, fn
        {key, _default} when is_atom(key) -> key
        key when is_atom(key) -> key
      end)

    allowed_set = MapSet.new(allowed_keys)

    {_seen, unknown, duplicated} =
      Enum.reduce(opts, {MapSet.new(), [], []}, fn {key, _value}, {seen, unknown, duplicated} ->
        cond do
          not MapSet.member?(allowed_set, key) ->
            {seen, [key | unknown], duplicated}

          MapSet.member?(seen, key) ->
            {seen, unknown, [key | duplicated]}

          true ->
            {MapSet.put(seen, key), unknown, duplicated}
        end
      end)

    unknown = unknown |> Enum.reverse() |> Enum.uniq()
    duplicated = duplicated |> Enum.reverse() |> Enum.uniq()

    if unknown != [] do
      raise ArgumentError,
            "unknown keys #{inspect(unknown)}, valid keys are: #{inspect(allowed_keys)}"
    end

    if duplicated != [] do
      raise ArgumentError, "duplicate keys #{inspect(duplicated)}"
    end

    Enum.reduce(schema, opts, fn
      {key, default}, acc -> Keyword.put_new(acc, key, default)
      _key, acc -> acc
    end)
  end

  def validate_options!(_opts, schema) when is_list(schema) do
    raise ArgumentError, "expected options to be a keyword list"
  end

  @doc """
  Raises `ArgumentError` unless `uri` has a host and an `http`, `https`, `ws` or
  `wss` scheme. A URL passed without a scheme parses with no host, and a
  scheme-relative or other-scheme URL cannot be sent as a signed AWS request.
  """
  def validate_host!(%URI{scheme: scheme, host: host})
      when scheme in ["http", "https", "ws", "wss"] and is_binary(host) and host != "", do: :ok

  def validate_host!(%URI{}) do
    raise ArgumentError,
          "cannot sign a URL without a host; pass an absolute http(s) or ws(s) URL"
  end

  defp normalize_entry_value(values, name) when is_list(values) do
    Enum.map_join(values, ",", &normalize_header_value(&1, name))
  end

  defp normalize_entry_value(value, name), do: normalize_header_value(value, name)

  @doc false
  def drop_unsigned_payload_header(%{"x-amz-content-sha256" => value} = headers, scheme)
      when scheme != "https" do
    if normalize_entry_value(value, "x-amz-content-sha256") == "UNSIGNED-PAYLOAD",
      do: Map.delete(headers, "x-amz-content-sha256"),
      else: headers
  end

  def drop_unsigned_payload_header(headers, _scheme), do: headers

  @doc """
  Splits normalized headers into `{to_sign, passthrough}` maps based on the
  default unsignable headers (`botocore.auth.SIGNED_HEADERS_BLACKLIST`) and
  `unsigned_headers`.
  """
  def split_unsigned_headers(headers, unsigned_headers \\ []) do
    unsigned_set =
      @default_unsigned_headers
      |> Enum.concat(Enum.map(unsigned_headers, &String.downcase(to_string(&1), :ascii)))
      |> MapSet.new()

    {unsigned, signable} =
      Enum.split_with(headers, fn {key, _value} ->
        MapSet.member?(unsigned_set, String.downcase(to_string(key), :ascii))
      end)

    {Map.new(signable), Map.new(unsigned)}
  end

  @doc false
  def validate_required_signed_headers!(unsigned_headers, required_headers)
      when is_list(unsigned_headers) and is_list(required_headers) do
    unsigned =
      unsigned_headers
      |> MapSet.new(&String.downcase(to_string(&1), :ascii))

    case Enum.find(required_headers, &MapSet.member?(unsigned, &1)) do
      nil ->
        :ok

      header ->
        raise ArgumentError, "#{header} is required in the AWS signature and cannot be unsigned"
    end
  end

  @doc """
  Filters out headers that should not be included in signing.
  AWS infrastructure and HTTP clients may add hop-by-hop, user-agent, or trace
  headers that should not be signed. Additional headers can be excluded via the
  `unsigned_headers` option.
  """
  def filter_unsignable_headers(headers, unsigned_headers \\ []) do
    {to_sign, _passthrough} = split_unsigned_headers(headers, unsigned_headers)
    to_sign
  end

  @doc """
  Validates and normalizes a single header value by refusing C0 control bytes
  other than HTAB (`0x09`) and DEL (`0x7F`), then trimming and collapsing runs
  of SP and HTAB (`[ \\t]+`) into a single space per AWS Signature Version 4
  canonicalization and RFC 9110 field-value rules.
  """
  def normalize_header_value(value, header_name \\ nil) do
    value = to_string(value)
    validate_header_value!(value, header_name)

    value
    |> then(&Regex.replace(~r/[ \t]+/, &1, " "))
    |> String.trim(" ")
  end

  defp validate_header_value!(value, header_name) do
    if has_invalid_header_value_byte?(value) do
      if header_name do
        raise ArgumentError,
              "invalid control byte in header value for #{inspect(header_name)}"
      else
        raise ArgumentError, "invalid control byte in header value"
      end
    end

    :ok
  end

  defp has_invalid_header_value_byte?(<<>>), do: false

  defp has_invalid_header_value_byte?(<<byte, rest::binary>>) do
    if (byte <= 0x1F and byte != 0x09) or byte == 0x7F do
      true
    else
      has_invalid_header_value_byte?(rest)
    end
  end

  @doc """
  Normalizes header values by validating field bytes and collapsing runs of SP
  and HTAB into a single space per AWS Signature Version 4 canonicalization.
  """
  def normalize_header_values(headers) do
    Map.new(headers, fn {key, value} ->
      {key, normalize_header_value(value, key)}
    end)
  end

  @doc """
  Builds the canonical `host` header value for a `%URI{}`.

  Wraps IPv6 literals in `[` and `]` and appends `:port` when `uri.port` is
  non-nil and differs from `URI.default_port(uri.scheme)`.
  """
  def host_header(%URI{host: nil}), do: nil

  def host_header(%URI{host: host, port: port, scheme: scheme}) do
    # Hostnames are case-insensitive and clients send them lowercase (always, on
    # HTTP/2); botocore signs `urlsplit(url).hostname`, which is lowercased.
    host = String.downcase(host, :ascii)

    bracketed_host =
      if String.contains?(host, ":") and not String.starts_with?(host, "[") do
        "[#{host}]"
      else
        host
      end

    if is_nil(port) or port == URI.default_port(scheme) do
      bracketed_host
    else
      "#{bracketed_host}:#{port}"
    end
  end

  @doc """
  Validates that query parameter keys and values are not lists.
  Lists in query parameters can cause encoding issues.
  """
  def validate_query_params(nil), do: nil
  def validate_query_params(query) when is_binary(query), do: query
  def validate_query_params({:raw, params}), do: {:raw, validate_query_params(params)}

  def validate_query_params(params) do
    Enum.each(params, fn {key, value} ->
      if is_list(key) or is_list(value) do
        raise ArgumentError,
              "Query parameter keys and values cannot be lists. Got: #{inspect(key)} => #{inspect(value)}"
      end
    end)

    params
  end

  def build_canonical_request(
        http_method,
        path,
        params,
        headers,
        hashed_payload,
        uri_escape_path \\ true
      ) do
    validate_query_params(params)
    query_params = canonical_query_string(params)

    sorted_headers =
      headers
      |> Enum.map(fn {key, value} ->
        name = String.downcase(to_string(key), :ascii)
        {name, normalize_header_value(value, name)}
      end)
      |> Enum.sort_by(&elem(&1, 0))

    header_params =
      Enum.map_join(sorted_headers, "\n", fn {key, value} -> "#{key}:#{value}" end)

    signed_header_params =
      Enum.map_join(sorted_headers, ";", &elem(&1, 0))

    hashed_payload =
      if hashed_payload == :unsigned,
        do: "UNSIGNED-PAYLOAD",
        else: hashed_payload

    encoded_path =
      if uri_escape_path do
        path
        |> normalize_url_path()
        |> String.split("/")
        |> Enum.map_join("/", &uri_encode/1)
      else
        path
      end

    "#{http_method}\n#{encoded_path}\n#{query_params}\n#{header_params}\n\n#{signed_header_params}\n#{hashed_payload}"
  end

  @doc """
  Normalizes a URL path for non-S3 services by collapsing empty segments and
  resolving `.` and `..` segments per RFC 3986 / `botocore.utils.normalize_url_path`.
  """
  def normalize_url_path(nil), do: "/"
  def normalize_url_path(""), do: "/"
  def normalize_url_path(path) when is_binary(path), do: remove_dot_segments(path)

  def remove_dot_segments(""), do: ""

  def remove_dot_segments(path) when is_binary(path) do
    output_segments =
      path
      |> String.split("/")
      |> Enum.reduce([], fn
        segment, acc when segment in ["", "."] -> acc
        "..", [] -> []
        "..", [_ | rest] -> rest
        segment, acc -> [segment | acc]
      end)
      |> Enum.reverse()

    leading = if String.starts_with?(path, "/"), do: "/", else: ""
    trailing = if String.ends_with?(path, "/") and output_segments != [], do: "/", else: ""

    leading <> Enum.join(output_segments, "/") <> trailing
  end

  @doc """
  Builds the sorted, AWS-encoded query string used in a canonical request.

  Accepts any enumerable of key/value pairs and preserves duplicate keys.
  """
  def canonical_query_string(params) do
    params
    |> Enum.map(fn {key, value} -> {uri_encode(key), uri_encode(value)} end)
    |> Enum.sort()
    |> Enum.map_join("&", fn {key, value} -> "#{key}=#{value}" end)
  end

  @doc """
  URI-encodes a value according to the AWS Signature Version 4 rules.
  """
  def uri_encode(value) do
    value
    |> to_string()
    |> :binary.bin_to_list()
    |> Enum.map_join(fn byte ->
      if unreserved?(byte) do
        <<byte>>
      else
        "%" <> Base.encode16(<<byte>>)
      end
    end)
  end

  defp unreserved?(byte) do
    byte in ?A..?Z or byte in ?a..?z or byte in ?0..?9 or byte in [?-, ?., ?_, ?~]
  end

  def signed_headers(headers) do
    headers
    |> Enum.map(fn {key, _value} -> String.downcase(to_string(key), :ascii) end)
    |> Enum.sort()
    |> Enum.join(";")
  end

  def build_string_to_sign(canonical_request, timestamp, scope, algorithm \\ "AWS4-HMAC-SHA256") do
    hashed_canonical_request = hash_sha256(canonical_request)
    "#{algorithm}\n#{timestamp}\n#{scope}\n#{hashed_canonical_request}"
  end

  def build_signing_key(secret_key, date, region, service) do
    hmac_sha256("AWS4#{secret_key}", date)
    |> hmac_sha256(region)
    |> hmac_sha256(service)
    |> hmac_sha256("aws4_request")
  end

  def build_signature(signing_key, string_to_sign) do
    hmac_sha256(signing_key, string_to_sign)
    |> bytes_to_string()
  end

  def hash_sha256(data) do
    :crypto.hash(:sha256, data)
    |> bytes_to_string()
  end

  def hmac_sha256(key, data), do: :crypto.mac(:hmac, :sha256, key, data)

  def bytes_to_string(bytes) do
    Base.encode16(bytes, case: :lower)
  end

  def format_time(time) do
    formatted_time =
      time
      |> NaiveDateTime.to_iso8601()
      |> String.split(".")
      |> List.first()
      |> String.replace("-", "")
      |> String.replace(":", "")

    formatted_time <> "Z"
  end

  def format_date(date) do
    date
    |> NaiveDateTime.to_date()
    |> Date.to_iso8601()
    |> String.replace("-", "")
  end

  @doc """
  Attempts to extract service and region from an AWS URL.
  Returns {service, region} or {nil, nil} if unable to parse.

  ## Examples

      iex> AWSAuth.Utils.parse_aws_url("https://s3.us-west-2.amazonaws.com/bucket/key")
      {"s3", "us-west-2"}

      iex> AWSAuth.Utils.parse_aws_url("https://bedrock-runtime.us-east-1.amazonaws.com/model/invoke")
      {"bedrock", "us-east-1"}

      iex> AWSAuth.Utils.parse_aws_url("https://example.com")
      {nil, nil}
  """
  def parse_aws_url(url) do
    uri = URI.parse(url)
    host = if is_binary(uri.host), do: String.downcase(uri.host, :ascii)
    parse_aws_host(host)
  end

  defp parse_aws_host(nil), do: {nil, nil}
  defp parse_aws_host("global.health.amazonaws.com"), do: {"health", "us-east-1"}
  defp parse_aws_host("global.health.amazonaws.com.cn"), do: {"health", "cn-northwest-1"}
  defp parse_aws_host("global.health.us-gov.amazonaws.com"), do: {"health", "us-gov-west-1"}

  defp parse_aws_host(host) do
    case aws_endpoint_parts(String.split(host, ".")) do
      {:ok, partition, endpoint_parts} ->
        {_, region} = endpoint = parse_aws_endpoint(endpoint_parts, partition)
        if eusc_partition_matches_region?(partition, region), do: endpoint, else: {nil, nil}

      :error ->
        {nil, nil}
    end
  end

  defp eusc_partition_matches_region?(_partition, nil), do: true
  defp eusc_partition_matches_region?(partition, "eusc-" <> _region), do: partition == :aws_eusc
  defp eusc_partition_matches_region?(partition, _region), do: partition != :aws_eusc

  defp aws_endpoint_parts(parts) do
    case Enum.reverse(parts) do
      ["com", "amazonaws" | reversed_endpoint] ->
        {:ok, :aws, Enum.reverse(reversed_endpoint)}

      ["cn", "com", "amazonaws" | reversed_endpoint] ->
        {:ok, :aws_cn, Enum.reverse(reversed_endpoint)}

      ["eu", "amazonaws" | reversed_endpoint] ->
        {:ok, :aws_eusc, Enum.reverse(reversed_endpoint)}

      ["aws", "api" | reversed_endpoint] ->
        {:ok, :aws, Enum.reverse(reversed_endpoint)}

      ["cn", "com", "amazonwebservices", "api" | reversed_endpoint] ->
        {:ok, :aws_cn, Enum.reverse(reversed_endpoint)}

      ["eu", "amazonwebservices", "api" | reversed_endpoint] ->
        {:ok, :aws_eusc, Enum.reverse(reversed_endpoint)}

      _other ->
        :error
    end
  end

  @aws_region_regex ~r/\A[a-z]{2,4}(?:-[a-z]+)+-\d+\z/
  @s3express_zonal_regex ~r/\As3express-(?:fips-)?[a-z]+\d+(?:-[a-z]+\d+)*-az\d+(?:-fips)?\z/

  defp parse_aws_endpoint(parts, partition) do
    cond do
      parts == [] or not Enum.all?(parts, &dns_label?/1) ->
        {nil, nil}

      s3_website_endpoint?(parts) ->
        {nil, nil}

      true ->
        case parse_s3_endpoint(Enum.reverse(parts), partition) do
          {:ok, result} -> result
          :error -> parse_regional_service(parts, partition)
        end
    end
  end

  defp s3_website_endpoint?(parts) do
    case Enum.reverse(parts) do
      ["s3-website-" <> _rest | _] -> true
      [_region, "s3-website" | _] -> true
      _other -> false
    end
  end

  # Recognizes documented S3 endpoint forms anchored to the full host (all
  # labels before the AWS partition suffix, reversed from right to left).
  defp parse_s3_endpoint(["s3-global", "accesspoint", _alias | _more], _partition),
    do: {:ok, {"s3", nil}}

  defp parse_s3_endpoint(["dualstack", "s3-global", "accesspoint", _alias | _more], _partition),
    do: {:ok, {"s3", nil}}

  defp parse_s3_endpoint(["s3" | _bucket_labels], :aws), do: {:ok, {"s3", "us-east-1"}}
  defp parse_s3_endpoint(["s3-external-1" | _bucket_labels], :aws), do: {:ok, {"s3", "us-east-1"}}

  defp parse_s3_endpoint(["aws-global", label | _bucket_labels], :aws)
       when label in ["s3", "s3-fips"], do: {:ok, {"s3", "us-east-1"}}

  defp parse_s3_endpoint(["s3-accelerate", _bucket | _more], :aws), do: {:ok, {"s3", nil}}

  defp parse_s3_endpoint(["dualstack", "s3-accelerate", _bucket | _more], :aws),
    do: {:ok, {"s3", nil}}

  defp parse_s3_endpoint(["s3-" <> region | _bucket_labels], _partition) do
    if aws_region?(region), do: {:ok, {"s3", region}}, else: :error
  end

  defp parse_s3_endpoint([region | tail], _partition) do
    if aws_region?(region) do
      match_regional_s3_tail(tail, region)
    else
      :error
    end
  end

  defp parse_s3_endpoint(_rev, _partition), do: :error

  defp match_regional_s3_tail(["dualstack", "fips", label | prefix], region),
    do: match_s3_service(label, :fips_dualstack, prefix, region)

  defp match_regional_s3_tail(["fips", "dualstack", label | prefix], region),
    do: match_s3_service(label, :fips_dualstack, prefix, region)

  defp match_regional_s3_tail(["dualstack", label | prefix], region),
    do: match_s3_service(label, :dualstack, prefix, region)

  defp match_regional_s3_tail(["fips", label | prefix], region),
    do: match_s3_service(label, :fips, prefix, region)

  defp match_regional_s3_tail([label | prefix], region),
    do: match_s3_service(label, :plain, prefix, region)

  defp match_regional_s3_tail([], _region), do: :error

  defp match_s3_service("s3", _mode, _prefix, region), do: {:ok, {"s3", region}}

  defp match_s3_service("s3-fips", mode, _prefix, region) when mode in [:plain, :dualstack],
    do: {:ok, {"s3", region}}

  defp match_s3_service("s3-dualstack", mode, _prefix, region) when mode in [:plain, :fips],
    do: {:ok, {"s3", region}}

  defp match_s3_service("s3-control", _mode, prefix, region) when length(prefix) <= 1,
    do: {:ok, {"s3", region}}

  defp match_s3_service("s3-control-fips", mode, prefix, region)
       when mode in [:plain, :dualstack] and length(prefix) <= 1, do: {:ok, {"s3", region}}

  defp match_s3_service("s3-accesspoint", _mode, [_ap], region), do: {:ok, {"s3", region}}

  defp match_s3_service("s3-accesspoint-fips", mode, [_ap], region)
       when mode in [:plain, :dualstack], do: {:ok, {"s3", region}}

  defp match_s3_service("s3-outposts", _mode, prefix, region) when length(prefix) <= 2,
    do: {:ok, {"s3-outposts", region}}

  defp match_s3_service("s3-outposts-fips", mode, prefix, region)
       when mode in [:plain, :dualstack] and length(prefix) <= 2,
       do: {:ok, {"s3-outposts", region}}

  defp match_s3_service("s3-object-lambda", _mode, prefix, region) when length(prefix) <= 1,
    do: {:ok, {"s3-object-lambda", region}}

  defp match_s3_service("s3-object-lambda-fips", mode, prefix, region)
       when mode in [:plain, :dualstack] and length(prefix) <= 1,
       do: {:ok, {"s3-object-lambda", region}}

  defp match_s3_service("s3express-control", _mode, [], region), do: {:ok, {"s3express", region}}

  defp match_s3_service("s3express-control-fips", mode, [], region)
       when mode in [:plain, :dualstack], do: {:ok, {"s3express", region}}

  defp match_s3_service(label, mode, prefix, region) when length(prefix) <= 1 do
    if Regex.match?(@s3express_zonal_regex, label) and
         (not String.contains?(label, "-fips") or mode in [:plain, :dualstack]) do
      {:ok, {"s3express", region}}
    else
      :error
    end
  end

  defp match_s3_service(_label, _mode, _prefix, _region), do: :error

  defp aws_region?(label), do: Regex.match?(@aws_region_regex, label)

  defp s3_reserved_label?(label) do
    label == "s3" or
      String.starts_with?(label, "s3-") or
      String.starts_with?(label, "s3express-")
  end

  defp parse_regional_service([service], partition) do
    normalized = strip_fips(service)
    signing_name = AWSAuth.SigningNames.get(normalized, normalized)

    if s3_family?(signing_name) or s3_reserved_label?(normalized) do
      {nil, nil}
    else
      {signing_name, global_region_for(signing_name, partition)}
    end
  end

  defp parse_regional_service([service, region], partition) do
    normalized = strip_fips(service)
    signing_name = AWSAuth.SigningNames.get(normalized, normalized)

    if s3_family?(signing_name) or s3_reserved_label?(normalized) or s3_reserved_label?(region) do
      {nil, nil}
    else
      {signing_name, normalize_region_label(region, signing_name, partition)}
    end
  end

  defp parse_regional_service([_first, _second | _rest] = parts, partition) do
    {leading, [region]} = Enum.split(parts, -1)

    labels =
      leading
      |> Enum.reject(&(&1 in ["fips", "dualstack"]))
      |> Enum.map(&strip_fips/1)

    with {:ok, signing_name} <- regional_signing_name(labels),
         false <- s3_family?(signing_name) or s3_reserved_label?(region) do
      {signing_name, normalize_region_label(region, signing_name, partition)}
    else
      _ -> {nil, nil}
    end
  end

  defp parse_regional_service(_parts, _partition), do: {nil, nil}

  defp regional_signing_name([single]) do
    if s3_reserved_label?(single),
      do: :error,
      else: {:ok, AWSAuth.SigningNames.get(single, single)}
  end

  defp regional_signing_name(labels), do: AWSAuth.SigningNames.fetch(Enum.join(labels, "."))

  defp strip_fips(label), do: String.trim_trailing(label, "-fips")

  defp normalize_region_label(region, signing_name, partition)
       when region in ["global", "aws-global", "aws-cn-global"] do
    global_region_for(signing_name, partition)
  end

  defp normalize_region_label(region, _signing_name, _partition)
       when region in ["us-gov", "aws-us-gov-global"], do: "us-gov-west-1"

  defp normalize_region_label(region, _signing_name, _partition) do
    region
    |> String.trim_leading("fips-")
    |> String.trim_trailing("-fips")
  end

  defp global_region_for("codecatalyst", :aws), do: "aws-global"

  defp global_region_for(service, :aws)
       when service in ["networkmanager", "route53-recovery-control-config"], do: "us-west-2"

  defp global_region_for(service, :aws_cn) when service in ["iam", "support"], do: "cn-north-1"
  defp global_region_for(_signing_name, :aws_cn), do: "cn-northwest-1"
  defp global_region_for(_signing_name, _partition), do: "us-east-1"
end
