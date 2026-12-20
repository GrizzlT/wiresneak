{ nixpkgs, system }:
let
  inherit (nixpkgs) lib;
  pkgs = nixpkgs.legacyPackages.${system};
  # RFC 5737 documentation addresses and RFC 8032 Ed25519 test vectors.
  nodes = {
    alpha = {
      address = "192.0.2.1";
      publicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    };
    beta = {
      address = "192.0.2.2";
      publicKey = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    };
    gamma = {
      address = "192.0.2.3";
      publicKey = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
    };
  };
  host =
    settings:
    (lib.nixosSystem {
      inherit system;
      modules = [
        ./module.nix
        {
          networking.hostName = "alpha";
          system.stateVersion = "25.11";
          services.irohMesh = lib.recursiveUpdate {
            enable = true;
            network = {
              inherit nodes;
              subnet = "192.0.2.0/28";
            };
            privateKeyFile = "/run/secrets/mesh-key";
          } settings;
        }
      ];
    }).config;
  valid =
    settings:
    lib.all (a: a.assertion) (
      lib.filter (a: !a.assertion && lib.hasPrefix "irohMesh:" a.message) (host settings).assertions
    );
  alpha = host { };
  withRelay = host {
    network.relays.servers.primary.url = "https://iroh.example.org";
    relay = {
      enable = true;
      domain = "iroh.example.org";
    };
  };
  keyCheck = pkgs.writeShellScript "check-mesh-key" alpha.systemd.services.iroh-mesh.preStart;
  unit = alpha.systemd.services.iroh-mesh.serviceConfig;
  configs = lib.mapAttrs (
    nodeName: _: (host { inherit nodeName; }).services.irohMesh.configFile
  ) nodes;
in
assert valid { };
assert !(valid { network.relays.usePublicRelays = false; });
assert
  withRelay.systemd.services.iroh-mesh.serviceConfig.IPAddressDeny
  == [ withRelay.services.irohMesh.network.subnet ];
assert
  withRelay.services.nginx.virtualHosts."iroh.example.org".locations."= /relay".proxyWebsockets;
assert !(valid { nodeName = "absent"; });
assert !(valid { network.nodes.beta.address = nodes.gamma.address; });
assert !(valid { network.nodes.beta.publicKey = nodes.gamma.publicKey; });
assert !(valid { network.nodes.gamma.address = "198.51.100.1"; });
assert !(valid { network.subnet = "192.0.2.1/28"; });
assert !(valid { privateKeyFile = "/nix/store/invalid"; });
assert unit.LoadCredential == "identity:/run/secrets/mesh-key";
assert unit.Type == "notify";
assert builtins.length unit.ExecStartPost == 4;
assert lib.hasSuffix "route add 192.0.2.2/32 dev mesh0 src 192.0.2.1" (
  builtins.elemAt unit.ExecStartPost 2
);
pkgs.runCommand "wiresneak-mesh-check" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  python3 - <<PY
  import json, tomllib
  from pathlib import Path
  nodes = json.loads(r'${builtins.toJSON nodes}')
  configs = json.loads(r'${builtins.toJSON configs}')
  relay = tomllib.loads(Path("${withRelay.services.irohMesh.relay.configFile}").read_text())
  assert relay["access"] == {"allowlist": [n["publicKey"] for n in nodes.values()]}
  assert relay["http_bind_addr"] == "127.0.0.1:3340"
  assert relay["metrics_bind_addr"] == "127.0.0.1:9334"
  client = tomllib.loads(Path("${withRelay.services.irohMesh.configFile}").read_text())
  assert client["Interface"]["RelayURLs"] == ["https://iroh.example.org"]
  assert client["Interface"]["UsePublicRelays"]
  for name, path in configs.items():
      data = tomllib.loads(Path(path).read_text())
      assert data["Interface"] == {
          "RelayURLs": [], "UsePublicRelays": True,
          "PrivateKey": "/run/credentials/iroh-mesh.service/identity",
          "Addresses": [nodes[name]["address"] + "/28"],
      }
      assert data["Peer"] == [
          {"PublicKey": peer["publicKey"], "AllowedIPs": [peer["address"] + "/32"]}
          for other, peer in nodes.items() if name != other
      ]
  PY
  export CREDENTIALS_DIRECTORY="$TMPDIR"
  ${lib.getExe alpha.services.irohMesh.package} genkey > identity
  if ${keyCheck}; then
    echo "accepted a mismatched identity" >&2
    exit 1
  fi
  ${lib.getExe alpha.services.irohMesh.package} pubkey < identity > public-key
  read -r publicKey < public-key
  sed "s/${nodes.alpha.publicKey}/$publicKey/g" ${keyCheck} > matching-key.sh
  bash matching-key.sh
  touch $out
''
