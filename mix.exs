defmodule ExAWSAuth.MixProject do
  use Mix.Project

  @version "1.10.0"
  @source_url "https://github.com/neilberkman/ex_aws_auth"

  def project do
    [
      app: :ex_aws_auth,
      name: "AWSAuth",
      version: @version,
      elixir: "~> 1.17",
      source_url: @source_url,
      homepage_url: @source_url,
      description: description(),
      package: package(),
      deps: deps(),
      docs: docs(),
      test_coverage: [tool: ExCoveralls]
    ]
  end

  def cli do
    [
      preferred_envs: [coveralls: :test]
    ]
  end

  def application do
    [extra_applications: [:logger, :crypto]]
  end

  defp deps do
    [
      # Optional: Req plugin support
      {:req, "~> 0.7", optional: true},
      # Req's HTTP client. Not used directly; the floor keeps Req users off
      # mint releases with open advisories (EEF-CVE-2026-144982 and five
      # others, fixed by 1.12.0) and off 1.12.0 itself, which raises on OS
      # trust stores holding a certificate OTP cannot decode as a plain
      # certificate.
      {:mint, ">= 1.12.1 and < 2.0.0", optional: true},
      {:jason, "~> 1.4", optional: true},

      # Dev/Test dependencies
      {:ex_doc, "~> 0.39", only: :dev, runtime: false},
      {:excoveralls, "~> 0.18", only: :test},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:quokka, "~> 2.11", only: :dev}
    ]
  end

  defp description do
    """
    AWS Signature Version 4 and 4A Signing Library - Community-maintained fork
    """
  end

  defp package do
    [
      files: ["lib", "mix.exs", "README*", "LICENSE", "CHANGELOG.md"],
      maintainers: ["Neil Berkman"],
      licenses: ["Apache-2.0"],
      links: %{
        "Changelog" => "https://hexdocs.pm/ex_aws_auth/changelog.html",
        "GitHub" => @source_url
      }
    ]
  end

  defp docs do
    [
      extras: [
        "README.md",
        "CHANGELOG.md"
      ],
      main: "readme",
      source_ref: "v#{@version}",
      source_url: @source_url,
      groups_for_extras: [
        Changelog: ~r/CHANGELOG\.md/
      ],
      groups_for_modules: [
        Core: [AWSAuth, AWSAuth.Credentials],
        Streaming: [AWSAuth.EventStream, AWSAuth.S3Chunked],
        Plugins: [AWSAuth.Req]
      ]
    ]
  end
end
