defmodule NextSSL.MixProject do
  use Mix.Project

  @version "0.0.2"
  @url "https://github.com/QudsLab/NextSSL"

  def project do
    [
      app: :nextssl,
      version: @version,
      elixir: "~> 1.16",
      compilers: [:elixir_make] ++ Mix.compilers(),
      make_clean: ["clean"],
      deps: [{:elixir_make, "~> 0.9", runtime: false}, {:ex_doc, "~> 0.34", only: :dev, runtime: false}],
      description: "NextSSL (Next Superset Security Library): open archive of cryptographic algorithms, post-quantum first",
      package: [
        licenses: ["Apache-2.0"],
        links: %{"GitHub" => @url},
        files: ~w(lib c_src/nextssl_nif.c c_src/dispatch.h Makefile mix.exs README.md LICENSE)
      ],
      source_url: @url,
      docs: [main: "NextSSL", extras: ["README.md"]]
    ]
  end

  def application, do: [extra_applications: [:crypto, :inets, :public_key, :ssl]]
end
