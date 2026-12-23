# Noir is not packaged in nixpkgs, so we repackage the official prebuilt
# release binaries. The version must match what provekit expects
# (see .github/workflows/noir-ci.yml and CONTRIBUTING.md).
{ stdenv, lib, fetchurl, autoPatchelfHook }:

let
  artifacts = {
    aarch64-darwin = {
      target = "aarch64-apple-darwin";
      hash = "sha256-rCFm/Ab+KJ/SUk+eudoihVAVnJduiMEBO/xtDgtKIwk=";
    };
    x86_64-darwin = {
      target = "x86_64-apple-darwin";
      hash = "sha256-po8IxlbXsuAWD+7kGU/up5DUnlgrQLhzpy3IRz1z1k8=";
    };
    x86_64-linux = {
      target = "x86_64-unknown-linux-gnu";
      hash = "sha256-pi9bRKbbjKjwwg+EGqeI6lZ3blqvLr1nLALc85eQEmQ=";
    };
    aarch64-linux = {
      target = "aarch64-unknown-linux-gnu";
      hash = "sha256-tK1lIaWAxXZUjx/IJA1/KyRatWmp6N3jPsDda4zVUFY=";
    };
  };
  artifact = artifacts.${stdenv.hostPlatform.system};
in stdenv.mkDerivation rec {
  pname = "nargo";
  version = "1.0.0";

  src = fetchurl {
    url = "https://github.com/noir-lang/noir/releases/download/v${version}/noir-${artifact.target}.tar.gz";
    hash = artifact.hash;
  };

  sourceRoot = ".";

  nativeBuildInputs = lib.optionals stdenv.isLinux [ autoPatchelfHook ];
  buildInputs = lib.optionals stdenv.isLinux [ stdenv.cc.cc.lib ];

  installPhase = ''
    runHook preInstall
    install -Dm755 nargo $out/bin/nargo
    runHook postInstall
  '';

  meta = {
    description = "Noir compiler and package manager";
    homepage = "https://noir-lang.org";
    mainProgram = "nargo";
  };
}
