defmodule AWSAuth.S3Chunked do
  @moduledoc """
  AWS Signature Version 4 and 4A streaming payload signing for S3 uploads.

  `sign_request/5` signs the initial request and returns both its headers and a
  lazy `aws-chunked` body. The input is rechunked deterministically, so the
  encoded `content-length` can be calculated before the body is consumed.

  This module supports SigV4 and SigV4a, as well as signed trailing checksum
  headers.

  ## Example

      signed =
        AWSAuth.S3Chunked.sign_request(
          credentials,
          "PUT",
          "https://bucket.s3.us-east-1.amazonaws.com/key",
          File.stream!(path, [], 64 * 1024),
          decoded_content_length: File.stat!(path).size
        )

      Req.put!(signed.url, headers: signed.headers, body: signed.body)

  The returned request is signed once (with a fixed timestamp and seed
  signature); do not also attach `AWSAuth.Req`. Enabling `Req` retries replays
  the same `authorization`, `x-amz-date`, and chunk signatures on each attempt,
  which succeeds only until the server's clock-skew window closes. To re-sign
  with a fresh timestamp on retry, call `sign_request/5` again for each attempt.
  """

  alias AWSAuth.Credentials
  alias AWSAuth.Signature
  alias AWSAuth.Utils

  @default_chunk_size 64 * 1024
  @min_chunk_size 8 * 1024
  @empty_sha256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  @allowed_trailers ~w(
    x-amz-checksum-crc32
    x-amz-checksum-crc32c
    x-amz-checksum-crc64nvme
    x-amz-checksum-sha1
    x-amz-checksum-sha256
  )
  @generated_signing_headers ~w(
    authorization
    x-amz-content-sha256
    x-amz-date
    x-amz-region-set
    x-amz-security-token
    x-amz-s3session-token
  )

  defstruct [:url, :headers, :body, :content_length, :decoded_content_length]

  @type t :: %__MODULE__{
          url: String.t(),
          headers: %{String.t() => String.t()},
          body: term(),
          content_length: non_neg_integer(),
          decoded_content_length: non_neg_integer()
        }

  @type signature_version :: :sigv4 | :sigv4a

  @doc """
  Signs an S3 request and encodes its body as a signed `aws-chunked` stream.

  The body may be a binary, iodata, or an enumerable of iodata. For a binary or
  iodata value, `:decoded_content_length` is inferred. For any other enumerable,
  it is required.

  Options:

    * `:headers` - additional request headers
    * `:region` - signing region override
    * `:service` - an S3-family signing name (default: detected from URL or `"s3"`)
    * `:timestamp` - signing time
    * `:decoded_content_length` - raw body length, required for streams
    * `:chunk_size` - raw bytes per non-final signed chunk (default: `65_536` / 64 KiB).
      S3 requires every non-final chunk to be at least `8_192` bytes (8 KiB);
      smaller values raise `ArgumentError` unless `allow_small_chunks: true` is
      set. The final data chunk (for bodies shorter than `:chunk_size` or the
      trailing remainder) and the terminating `0`-byte chunk may always be
      smaller than `8_192` bytes.
    * `:allow_small_chunks` - set to `true` to allow `:chunk_size` values below
      `8_192` bytes for S3-compatible services (default: `false`)
    * `:trailers` - map/list containing one or more supported S3 checksum trailers
    * `:signature_version` - `:sigv4` (default) or `:sigv4a`
    * `:region_set` - SigV4a region set string/list, including wildcards.
      Precedence: explicit `:region_set` option > existing canonicalized
      `x-amz-region-set` header > `"*"` for S3 Multi-Region Access Point hosts >
      resolved region (raising `ArgumentError` if none is available).
      A caller-provided region-set header is trusted signing input; pass this
      option explicitly when application configuration must take precedence.
    * `:auth_scheme` - authentication scheme (`:sigv4` or `:s3express_session`;
      when `:s3express_session`, sends and signs the session token as
      `x-amz-s3session-token` instead of `x-amz-security-token`, default:
      `:sigv4`)
    * `:s3express_session` - boolean shorthand equivalent to
      `auth_scheme: :s3express_session` when `true` (default: `false`)

  The body raises if the enumerable produces a different number of raw bytes
  than `:decoded_content_length`.
  """
  @spec sign_request(Credentials.t(), String.t(), String.t(), term(), keyword()) :: t()
  def sign_request(credentials, http_method, url, body, opts \\ [])

  def sign_request(%Credentials{} = credentials, http_method, url, body, opts)
      when is_list(opts) do
    opts =
      Utils.validate_options!(opts, [
        :headers,
        :region,
        :service,
        :timestamp,
        :decoded_content_length,
        :chunk_size,
        :allow_small_chunks,
        :trailers,
        :signature_version,
        :region_set,
        :auth_scheme,
        :s3express_session
      ])

    Utils.validate_credentials!(credentials.access_key_id, credentials.secret_access_key)
    Utils.validate_session_token!(credentials.session_token)

    service = s3_service!(opts, url)

    signature_version =
      opts |> Keyword.get(:signature_version, :sigv4) |> Signature.normalize_version!()

    region = signing_region(signature_version, opts, url, credentials)

    timestamp = opts |> Keyword.get(:timestamp, DateTime.utc_now()) |> to_naive()

    allow_small_chunks =
      opts |> Keyword.get(:allow_small_chunks, false) |> normalize_allow_small_chunks!()

    chunk_size =
      normalize_chunk_size!(
        Keyword.get(opts, :chunk_size, @default_chunk_size),
        allow_small_chunks
      )

    {source, decoded_content_length} =
      normalize_body!(body, Keyword.get(opts, :decoded_content_length))

    trailers = normalize_trailers!(Keyword.get(opts, :trailers, %{}))

    content_length =
      encoded_content_length(
        decoded_content_length,
        chunk_size,
        signature_version,
        trailers,
        allow_small_chunks: allow_small_chunks
      )

    headers_to_drop = generated_headers_to_drop(signature_version)

    headers =
      opts
      |> Keyword.get(:headers, %{})
      |> Utils.normalize_headers()
      |> Map.drop(headers_to_drop)
      |> reject_transfer_encoding!()
      |> put_content_encoding()
      |> Map.put("content-length", to_string(content_length))
      |> Map.put("x-amz-decoded-content-length", to_string(decoded_content_length))
      |> put_trailer_header(trailers)

    payload_mode = if map_size(trailers) == 0, do: :streaming, else: :streaming_trailer

    signing_opts =
      ([
         headers: headers,
         payload: payload_mode,
         timestamp: timestamp,
         signature_version: signature_version,
         return_format: :map
       ]
       |> maybe_put_opt(:region, region)
       |> maybe_put_opt(:region_set, Keyword.get(opts, :region_set))) ++
        Keyword.take(opts, [:auth_scheme, :s3express_session])

    signed_headers =
      AWSAuth.sign_authorization_header(
        credentials,
        http_method,
        url,
        service,
        signing_opts
      )

    seed_signature = extract_signature!(signed_headers["authorization"])
    date = Utils.format_date(timestamp)
    amz_date = Utils.format_time(timestamp)
    scope = Signature.credential_scope(signature_version, date, region, service)

    signing_material =
      Signature.stream_signing_material(
        signature_version,
        credentials.access_key_id,
        credentials.secret_access_key,
        date,
        region,
        service
      )

    stream_opts = %{
      amz_date: amz_date,
      scope: scope,
      signature_version: signature_version,
      signing_material: signing_material,
      chunk_size: chunk_size,
      decoded_content_length: decoded_content_length,
      trailers: trailers
    }

    %__MODULE__{
      url: url,
      headers: signed_headers,
      body: encode_stream(source, seed_signature, stream_opts),
      content_length: content_length,
      decoded_content_length: decoded_content_length
    }
  end

  def sign_request(credentials, _http_method, _url, _body, _opts)
      when not is_struct(credentials, Credentials) do
    raise ArgumentError, "expected credentials to be an %AWSAuth.Credentials{} struct"
  end

  def sign_request(%Credentials{}, _http_method, _url, _body, _opts) do
    raise ArgumentError, "expected options to be a keyword list"
  end

  defp s3_service!(opts, url) do
    {detected_service, _detected_region} = Utils.parse_aws_url(url)

    service =
      (Keyword.get(opts, :service) || detected_service || "s3")
      |> to_string()
      |> Utils.validate_signing_field!(:service)

    if !Utils.s3_family?(service) do
      raise ArgumentError,
            "S3 chunked signing requires an S3-family service, got: #{inspect(service)}"
    end

    service
  end

  defp signing_region(:sigv4, opts, url, credentials) do
    opts
    |> Keyword.get(:region)
    |> AWSAuth.resolve_region(url, credentials)
    |> Utils.validate_signing_field!(:region)
    |> String.downcase()
  end

  defp signing_region(:sigv4a, opts, _url, _credentials) do
    case Keyword.get(opts, :region) do
      region when is_binary(region) and region != "" ->
        Utils.validate_signing_field!(region, :region)

      other ->
        other
    end
  end

  defp generated_headers_to_drop(:sigv4), do: @generated_signing_headers

  defp generated_headers_to_drop(:sigv4a),
    do: List.delete(@generated_signing_headers, "x-amz-region-set")

  @doc """
  Returns the encoded body length for a deterministic signed stream.

  Enforces S3's `8_192`-byte minimum `:chunk_size` unless `allow_small_chunks: true`
  is passed in `opts`.
  """
  @spec encoded_content_length(
          non_neg_integer(),
          pos_integer(),
          signature_version(),
          map() | list(),
          keyword()
        ) :: non_neg_integer()
  def encoded_content_length(
        decoded_length,
        chunk_size,
        signature_version,
        trailers \\ %{},
        opts \\ []
      )

  def encoded_content_length(decoded_length, chunk_size, signature_version, trailers, opts)
      when is_integer(decoded_length) and decoded_length >= 0 and is_list(opts) do
    opts = Utils.validate_options!(opts, allow_small_chunks: false)
    allow_small_chunks = normalize_allow_small_chunks!(opts[:allow_small_chunks])
    chunk_size = normalize_chunk_size!(chunk_size, allow_small_chunks)
    signature_version = Signature.normalize_version!(signature_version)
    trailers = normalize_trailers!(trailers)
    signature_length = Signature.stream_signature_length(signature_version)

    full_chunks = div(decoded_length, chunk_size)
    remainder = rem(decoded_length, chunk_size)

    full_length =
      full_chunks *
        encoded_chunk_length(chunk_size, signature_length)

    remainder_length =
      if remainder == 0, do: 0, else: encoded_chunk_length(remainder, signature_length)

    final_length =
      if map_size(trailers) == 0 do
        byte_size("0;chunk-signature=") + signature_length + byte_size("\r\n\r\n")
      else
        byte_size("0;chunk-signature=") +
          signature_length +
          byte_size("\r\n") +
          byte_size(trailer_wire_prefix(trailers)) +
          byte_size("x-amz-trailer-signature:") +
          signature_length +
          byte_size("\r\n\r\n")
      end

    full_length + remainder_length + final_length
  end

  def encoded_content_length(decoded_length, _chunk_size, _signature_version, _trailers, _opts)
      when is_integer(decoded_length) and decoded_length >= 0 do
    raise ArgumentError, "expected options to be a keyword list"
  end

  def encoded_content_length(decoded_length, _chunk_size, _signature_version, _trailers, _opts) do
    raise ArgumentError,
          ":decoded_content_length must be a non-negative integer, got: #{inspect(decoded_length)}"
  end

  defp encode_stream(source, seed_signature, opts) do
    initial_state = Map.merge(opts, %{buffer: "", seen: 0, previous_signature: seed_signature})

    Stream.transform(
      source,
      fn -> initial_state end,
      &consume_source_item/2,
      &finish_stream/1,
      fn _state -> :ok end
    )
  end

  defp consume_source_item(item, state) do
    bytes = to_iodata_binary!(item)
    seen = state.seen + byte_size(bytes)

    if seen > state.decoded_content_length do
      raise ArgumentError,
            "S3 chunked body produced more than the declared " <>
              "#{state.decoded_content_length} decoded bytes"
    end

    {chunks, buffer} = split_full_chunks(state.buffer <> bytes, state.chunk_size, [])

    {encoded, previous_signature} =
      Enum.map_reduce(chunks, state.previous_signature, fn chunk, previous ->
        sign_and_encode_chunk(chunk, previous, state)
      end)

    {encoded, %{state | buffer: buffer, seen: seen, previous_signature: previous_signature}}
  end

  defp finish_stream(state) do
    if state.seen != state.decoded_content_length do
      raise ArgumentError,
            "S3 chunked body produced #{state.seen} decoded bytes; " <>
              "expected #{state.decoded_content_length}"
    end

    {data_chunks, previous_signature} =
      if state.buffer == "" do
        {[], state.previous_signature}
      else
        {encoded, signature} =
          sign_and_encode_chunk(state.buffer, state.previous_signature, state)

        {[encoded], signature}
      end

    {zero_chunk, zero_signature} = sign_and_encode_final_chunk(previous_signature, state)

    final =
      if map_size(state.trailers) == 0 do
        zero_chunk <> "\r\n\r\n"
      else
        zero_chunk <> encode_trailers(zero_signature, state)
      end

    {data_chunks ++ [final], %{state | previous_signature: zero_signature}}
  end

  defp sign_and_encode_chunk(chunk, previous_signature, state) do
    string_to_sign =
      Enum.join(
        [
          Signature.payload_algorithm(state.signature_version),
          state.amz_date,
          state.scope,
          previous_signature,
          @empty_sha256,
          Utils.hash_sha256(chunk)
        ],
        "\n"
      )

    signature = stream_signature(string_to_sign, state)
    wire_signature = Signature.wire_stream_signature(state.signature_version, signature)

    encoded =
      hex_chunk_size(byte_size(chunk)) <>
        ";chunk-signature=" <>
        wire_signature <>
        "\r\n" <>
        chunk <>
        "\r\n"

    {encoded, signature}
  end

  defp sign_and_encode_final_chunk(previous_signature, state) do
    {encoded, signature} = sign_and_encode_chunk("", previous_signature, state)
    {String.trim_trailing(encoded, "\r\n"), signature}
  end

  defp encode_trailers(previous_signature, state) do
    canonical = trailer_canonical(state.trailers)

    string_to_sign =
      Enum.join(
        [
          Signature.trailer_algorithm(state.signature_version),
          state.amz_date,
          state.scope,
          previous_signature,
          Utils.hash_sha256(canonical)
        ],
        "\n"
      )

    signature = stream_signature(string_to_sign, state)
    wire_signature = Signature.wire_stream_signature(state.signature_version, signature)

    "\r\n" <>
      trailer_wire_prefix(state.trailers) <>
      "x-amz-trailer-signature:" <>
      wire_signature <>
      "\r\n\r\n"
  end

  defp stream_signature(string_to_sign, state) do
    Signature.stream_signature(
      state.signature_version,
      state.signing_material,
      string_to_sign
    )
  end

  defp split_full_chunks(data, chunk_size, acc) when byte_size(data) >= chunk_size do
    <<chunk::binary-size(^chunk_size), rest::binary>> = data
    split_full_chunks(rest, chunk_size, [chunk | acc])
  end

  defp split_full_chunks(data, _chunk_size, acc), do: {Enum.reverse(acc), data}

  defp encoded_chunk_length(chunk_length, signature_length) do
    byte_size(hex_chunk_size(chunk_length)) +
      byte_size(";chunk-signature=") +
      signature_length +
      byte_size("\r\n") +
      chunk_length +
      byte_size("\r\n")
  end

  defp hex_chunk_size(size) do
    size |> Integer.to_string(16) |> String.downcase(:ascii)
  end

  defp normalize_body!(body, decoded_content_length) when is_binary(body) do
    length = normalize_decoded_length!(decoded_content_length, byte_size(body))
    {[body], length}
  end

  defp normalize_body!(body, decoded_content_length) when is_list(body) do
    binary = to_iodata_binary!(body)
    length = normalize_decoded_length!(decoded_content_length, byte_size(binary))
    {[binary], length}
  end

  defp normalize_body!(body, nil) do
    if Enumerable.impl_for(body) do
      raise ArgumentError, ":decoded_content_length is required for an enumerable body"
    else
      raise ArgumentError, "body must be a binary, iodata, or enumerable of iodata"
    end
  end

  defp normalize_body!(body, decoded_content_length) do
    if Enumerable.impl_for(body) do
      {body, normalize_decoded_length!(decoded_content_length, nil)}
    else
      raise ArgumentError, "body must be a binary, iodata, or enumerable of iodata"
    end
  end

  defp normalize_decoded_length!(nil, inferred), do: inferred

  defp normalize_decoded_length!(length, inferred) when is_integer(length) and length >= 0 do
    if inferred != nil and inferred != length do
      raise ArgumentError,
            ":decoded_content_length is #{length}, but the body contains #{inferred} bytes"
    end

    length
  end

  defp normalize_decoded_length!(length, _inferred) do
    raise ArgumentError,
          ":decoded_content_length must be a non-negative integer, got: #{inspect(length)}"
  end

  defp normalize_chunk_size!(size, _allow_small_chunks) when not is_integer(size) or size <= 0 do
    raise ArgumentError, ":chunk_size must be a positive integer, got: #{inspect(size)}"
  end

  defp normalize_chunk_size!(size, false) when size < @min_chunk_size do
    raise ArgumentError,
          ":chunk_size must be at least #{@min_chunk_size} bytes for S3 non-final chunks " <>
            "(got: #{size}); pass allow_small_chunks: true for S3-compatible services"
  end

  defp normalize_chunk_size!(size, _allow_small_chunks), do: size

  defp normalize_allow_small_chunks!(value) when is_boolean(value), do: value

  defp normalize_allow_small_chunks!(value) do
    raise ArgumentError, ":allow_small_chunks must be a boolean, got: #{inspect(value)}"
  end

  defp maybe_put_opt(opts, _key, nil), do: opts
  defp maybe_put_opt(opts, key, value), do: Keyword.put(opts, key, value)

  defp normalize_trailers!(nil), do: %{}

  defp normalize_trailers!(trailers) do
    trailers = Utils.normalize_headers(trailers)

    Enum.each(trailers, fn {name, _value} ->
      if name not in @allowed_trailers do
        raise ArgumentError,
              "unsupported S3 trailing header #{inspect(name)}; expected one of " <>
                Enum.join(@allowed_trailers, ", ")
      end
    end)

    trailers
  end

  defp put_content_encoding(headers) do
    case Map.get(headers, "content-encoding") do
      nil ->
        Map.put(headers, "content-encoding", "aws-chunked")

      "" ->
        Map.put(headers, "content-encoding", "aws-chunked")

      value ->
        other_encodings =
          value
          |> String.split(",")
          |> Enum.map(&String.trim/1)
          |> Enum.reject(&(&1 == "" or String.downcase(&1, :ascii) == "aws-chunked"))

        Map.put(headers, "content-encoding", Enum.join(["aws-chunked" | other_encodings], ","))
    end
  end

  defp reject_transfer_encoding!(headers) do
    if Map.has_key?(headers, "transfer-encoding") do
      raise ArgumentError,
            "S3 chunked signing sets a fixed content-length; " <>
              "do not also pass a transfer-encoding header"
    end

    headers
  end

  defp put_trailer_header(headers, trailers) when map_size(trailers) == 0 do
    Map.delete(headers, "x-amz-trailer")
  end

  defp put_trailer_header(headers, trailers) do
    names = trailers |> Map.keys() |> Enum.sort() |> Enum.join(",")
    Map.put(headers, "x-amz-trailer", names)
  end

  defp trailer_canonical(trailers) do
    trailers
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map_join(fn {name, value} -> "#{name}:#{value}\n" end)
  end

  defp trailer_wire_prefix(trailers) do
    trailers
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map_join(fn {name, value} -> "#{name}:#{value}\r\n" end)
  end

  defp extract_signature!(authorization) when is_binary(authorization) do
    case Regex.run(~r/Signature=([0-9a-f]+)\z/, authorization) do
      [_, signature] -> signature
      _other -> raise ArgumentError, "authorization header does not contain an AWS signature"
    end
  end

  defp to_iodata_binary!(value) do
    IO.iodata_to_binary(value)
  rescue
    ArgumentError ->
      reraise ArgumentError,
              [message: "S3 chunked body elements must be valid iodata"],
              __STACKTRACE__
  end

  defp to_naive(%NaiveDateTime{} = timestamp), do: timestamp

  defp to_naive(%DateTime{} = timestamp) do
    timestamp
    |> DateTime.to_unix(:microsecond)
    |> DateTime.from_unix!(:microsecond)
    |> DateTime.to_naive()
  end

  defp to_naive(other) do
    raise ArgumentError, ":timestamp must be a DateTime or NaiveDateTime, got: #{inspect(other)}"
  end
end

defimpl Inspect, for: AWSAuth.S3Chunked do
  @redacted_headers MapSet.new([
                      "authorization",
                      "x-amz-security-token",
                      "x-amz-s3session-token"
                    ])

  def inspect(%AWSAuth.S3Chunked{} = chunked, opts) do
    redacted = %{chunked | headers: redact_headers(chunked.headers)}
    Inspect.Any.inspect(redacted, opts)
  end

  defp redact_headers(headers) when is_map(headers) do
    Map.new(headers, fn {key, value} -> {key, maybe_redact(key, value)} end)
  end

  defp redact_headers(headers) when is_list(headers) do
    Enum.map(headers, fn
      {key, value} -> {key, maybe_redact(key, value)}
      other -> other
    end)
  end

  defp redact_headers(other), do: other

  defp maybe_redact(key, value) do
    if redacted_header?(key), do: "[REDACTED]", else: value
  end

  defp redacted_header?(key) when is_binary(key) or is_atom(key) do
    down = key |> to_string() |> String.downcase(:ascii)

    MapSet.member?(@redacted_headers, down) or
      String.starts_with?(down, "x-amz-server-side-encryption-customer-key") or
      String.starts_with?(down, "x-amz-copy-source-server-side-encryption-customer-key")
  end

  defp redacted_header?(_key), do: false
end
