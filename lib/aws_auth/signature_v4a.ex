defmodule AWSAuth.SignatureV4a do
  @moduledoc false

  alias AWSAuth.Utils

  @algorithm "AWS4-ECDSA-P256-SHA256"
  @curve :secp256r1
  @max_counter 254

  # NIST P-256 group order minus two, encoded as a 32-byte big-endian integer.
  @n_minus_two <<
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0x00,
    0x00,
    0x00,
    0x00,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xBC,
    0xE6,
    0xFA,
    0xAD,
    0xA7,
    0x17,
    0x9E,
    0x84,
    0xF3,
    0xB9,
    0xCA,
    0xC2,
    0xFC,
    0x63,
    0x25,
    0x4F
  >>

  @doc false
  def algorithm, do: @algorithm

  @doc false
  def derive_private_key(access_key_id, secret_access_key) do
    AWSAuth.Utils.validate_credentials!(access_key_id, secret_access_key)
    input_key = "AWS4A" <> secret_access_key

    Enum.reduce_while(1..@max_counter, nil, fn counter, _acc ->
      fixed_input =
        <<0, 0, 0, 1>> <>
          @algorithm <>
          <<0>> <>
          access_key_id <>
          <<counter>> <>
          <<0, 0, 1, 0>>

      candidate = Utils.hmac_sha256(input_key, fixed_input)

      if candidate <= @n_minus_two do
        private_key =
          candidate
          |> :binary.decode_unsigned()
          |> Kernel.+(1)
          |> :binary.encode_unsigned()
          |> left_pad(32)

        {:halt, private_key}
      else
        {:cont, nil}
      end
    end) || raise "unable to derive a valid SigV4a P-256 private key"
  end

  @doc false
  def derive_public_key(access_key_id, secret_access_key) do
    private_key = derive_private_key(access_key_id, secret_access_key)
    {public_key, _private_key} = :crypto.generate_key(:ecdh, @curve, private_key)
    public_key
  end

  @doc false
  def sign(access_key_id, secret_access_key, string_to_sign) when is_binary(string_to_sign) do
    access_key_id
    |> derive_private_key(secret_access_key)
    |> sign_with_private_key(string_to_sign)
  end

  @doc false
  def sign_with_private_key(private_key, string_to_sign)
      when is_binary(private_key) and is_binary(string_to_sign) do
    :crypto.sign(:ecdsa, :sha256, string_to_sign, [private_key, @curve])
    |> Utils.bytes_to_string()
  end

  @doc false
  def verify(public_key, string_to_sign, signature_hex)
      when is_binary(public_key) and is_binary(string_to_sign) and is_binary(signature_hex) do
    case Base.decode16(signature_hex, case: :mixed) do
      {:ok, signature} ->
        :crypto.verify(:ecdsa, :sha256, string_to_sign, signature, [public_key, @curve])

      :error ->
        false
    end
  end

  defp left_pad(bytes, size) when byte_size(bytes) <= size do
    :binary.copy(<<0>>, size - byte_size(bytes)) <> bytes
  end
end
