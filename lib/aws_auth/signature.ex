defmodule AWSAuth.Signature do
  @moduledoc false

  alias AWSAuth.SignatureV4a
  alias AWSAuth.Utils

  @type version :: :sigv4 | :sigv4a

  @doc false
  @spec normalize_version!(term()) :: version()
  def normalize_version!(:sigv4), do: :sigv4
  def normalize_version!(:sigv4a), do: :sigv4a

  def normalize_version!(other) do
    raise ArgumentError,
          ":signature_version must be :sigv4 or :sigv4a, got: #{inspect(other)}"
  end

  @doc false
  def algorithm(:sigv4), do: "AWS4-HMAC-SHA256"
  def algorithm(:sigv4a), do: SignatureV4a.algorithm()

  @doc false
  def payload_algorithm(:sigv4), do: "AWS4-HMAC-SHA256-PAYLOAD"
  def payload_algorithm(:sigv4a), do: "AWS4-ECDSA-P256-SHA256-PAYLOAD"

  @doc false
  def trailer_algorithm(:sigv4), do: "AWS4-HMAC-SHA256-TRAILER"
  def trailer_algorithm(:sigv4a), do: "AWS4-ECDSA-P256-SHA256-TRAILER"

  @doc false
  def streaming_payload_value(:sigv4, false), do: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"

  def streaming_payload_value(:sigv4, true), do: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"

  def streaming_payload_value(:sigv4a, false), do: "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD"

  def streaming_payload_value(:sigv4a, true),
    do: "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER"

  @doc false
  def credential_scope(:sigv4, date, region, service),
    do: "#{date}/#{region}/#{service}/aws4_request"

  def credential_scope(:sigv4a, date, _region, service), do: "#{date}/#{service}/aws4_request"

  @doc false
  def request_signature(:sigv4, _access_key, secret_key, date, region, service, string_to_sign) do
    secret_key
    |> Utils.build_signing_key(date, region, service)
    |> Utils.build_signature(string_to_sign)
  end

  def request_signature(:sigv4a, access_key, secret_key, _date, _region, _service, string_to_sign) do
    SignatureV4a.sign(access_key, secret_key, string_to_sign)
  end

  @doc false
  def stream_signing_material(:sigv4, _access_key, secret_key, date, region, service) do
    Utils.build_signing_key(secret_key, date, region, service)
  end

  def stream_signing_material(:sigv4a, access_key, secret_key, _date, _region, _service) do
    SignatureV4a.derive_private_key(access_key, secret_key)
  end

  @doc false
  def stream_signature(:sigv4, signing_key, string_to_sign),
    do: Utils.build_signature(signing_key, string_to_sign)

  def stream_signature(:sigv4a, private_key, string_to_sign),
    do: SignatureV4a.sign_with_private_key(private_key, string_to_sign)

  @doc false
  def wire_stream_signature(:sigv4, signature), do: signature

  def wire_stream_signature(:sigv4a, signature) do
    String.pad_trailing(signature, 144, "*")
  end

  @doc false
  def stream_signature_length(:sigv4), do: 64
  def stream_signature_length(:sigv4a), do: 144

  @doc false
  def normalize_region_set!(nil, default_region), do: normalize_region_set!(default_region, nil)

  def normalize_region_set!([], _default_region), do: invalid_region_set!([])

  def normalize_region_set!(regions, _default_region) when is_list(regions) do
    regions
    |> Enum.map_join(",", &normalize_region_entry!/1)
  end

  def normalize_region_set!(regions, _default_region) when is_binary(regions) do
    if String.contains?(regions, ["\r", "\n"]) do
      invalid_region_set!(regions)
    end

    regions
    |> String.split(",")
    |> Enum.map_join(",", &normalize_region_entry!/1)
  end

  def normalize_region_set!(regions, _default_region), do: invalid_region_set!(regions)

  defp normalize_region_entry!(region) do
    original = region
    region = to_string(original)

    if String.contains?(region, ["\r", "\n"]) do
      invalid_region_set!(original)
    end

    region = String.trim(region)

    if region == "" or Regex.match?(~r/[[:space:]]/, region) do
      invalid_region_set!(original)
    else
      region
    end
  end

  defp invalid_region_set!(regions) do
    raise ArgumentError,
          ":region_set must be a non-empty region string or list of regions, got: #{inspect(regions)}"
  end
end
