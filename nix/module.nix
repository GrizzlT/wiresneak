{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.services.irohMesh;
  inherit (cfg.network) nodes subnet;
  local = nodes.${cfg.nodeName};
  peers = builtins.attrValues (builtins.removeAttrs nodes [ cfg.nodeName ]);
  addrs = map (node: node.address) (builtins.attrValues nodes);
  keys = map (node: node.publicKey) (builtins.attrValues nodes);
  relayURLs = map (server: server.url) (builtins.attrValues cfg.network.relays.servers);
  iface = cfg.interface;
  prefix = builtins.elemAt (lib.splitString "/" subnet) 1;
  ip = "${pkgs.iproute2}/bin/ip";
  exe = lib.getExe cfg.package;
  credential = "/run/credentials/iroh-mesh.service/identity";
  toml = (pkgs.formats.toml { }).generate "wiresneak.toml" {
    Interface = {
      RelayURLs = relayURLs;
      UsePublicRelays = cfg.network.relays.usePublicRelays;
      PrivateKey = credential;
      Addresses = [ "${local.address}/${prefix}" ];
    };
    Peer = map (peer: {
      PublicKey = peer.publicKey;
      AllowedIPs = [ "${peer.address}/32" ];
    }) peers;
  };
  ipv4 = types.strMatching "[0-9]{1,3}([.][0-9]{1,3}){3}";
  parseIP =
    str:
    lib.foldl (
      acc: octet:
      let
        n = lib.toInt octet;
      in
      if acc == null || n > 255 || toString n != octet then null else acc * 256 + n
    ) 0 (lib.splitString "." str);
  base = parseIP (builtins.head (lib.splitString "/" subnet));
  size = lib.foldl (n: _: n * 2) 1 (lib.range 1 (32 - lib.toInt prefix));
  validHost =
    addr:
    let
      n = parseIP addr;
    in
    n != null && n > base && n < base + size - 1;
in
{
  imports = [ ./relay.nix ];
  options.services.irohMesh = {
    enable = lib.mkEnableOption "a Wiresneak IPv4 mesh over iroh";
    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = "Wiresneak package providing wiresneakd.";
    };
    interface = mkOption {
      type = types.strMatching "[a-zA-Z][a-zA-Z0-9_.-]{0,14}";
      default = "mesh0";
      description = "Name for the new Linux TUN interface.";
    };
    nodeName = mkOption {
      type = types.str;
      default = config.networking.hostName;
      description = "Local entry in network.nodes.";
    };
    privateKeyFile = mkOption {
      type = types.strMatching "/[a-zA-Z0-9_./+-]+";
      description = "Absolute runtime path to the private key text file. Do not use a Nix path literal.";
    };
    network = {
      relays = {
        usePublicRelays = mkOption {
          type = types.bool;
          default = true;
          description = "Use n0 as fallback, or by default when no HTTPS relays are configured.";
        };
        servers = mkOption {
          type = types.attrsOf (
            types.submodule {
              options.url = mkOption {
                type = types.strMatching "https://[a-zA-Z0-9.-]+(:[0-9]+)?/?";
                description = "HTTPS origin of an additional relay.";
              };
            }
          );
          default = { };
          description = "Preferred HTTPS relays. Iroh chooses within this pool by reachability and latency.";
        };
      };
      subnet = mkOption {
        type = types.strMatching "[0-9]{1,3}([.][0-9]{1,3}){3}/([1-9]|[12][0-9]|30)";
        example = "192.0.2.0/24";
        description = "IPv4 network shared by the mesh nodes.";
      };
      nodes = mkOption {
        type = types.attrsOf (
          types.submodule {
            options = {
              address = mkOption {
                type = ipv4;
                description = "Unique IPv4 host address without prefix length.";
              };
              publicKey = mkOption {
                type = types.strMatching "[0-9a-f]{64}";
                description = "Public key in lowercase hex from wiresneakd pubkey.";
              };
            };
          }
        );
        description = "All members of the mesh, including this host.";
      };
    };
    configFile = mkOption {
      type = types.path;
      readOnly = true;
      description = "Public daemon configuration generated for this node.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.network.relays.usePublicRelays || relayURLs != [ ];
        message = "irohMesh: at least one relay must be configured.";
      }
      {
        assertion = builtins.hasAttr cfg.nodeName nodes && builtins.length addrs >= 2;
        message = "irohMesh: network.nodes must include nodeName and at least one other node.";
      }
      {
        assertion = lib.allUnique keys && lib.allUnique addrs;
        message = "irohMesh: each node needs a unique public key and address.";
      }
      {
        assertion = base != null && lib.mod base size == 0 && lib.all validHost addrs;
        message = "irohMesh: use a canonical IPv4 subnet and usable host addresses inside it.";
      }
      {
        assertion = !(lib.hasPrefix "/nix/store/" cfg.privateKeyFile);
        message = "irohMesh: privateKeyFile must be outside the Nix store.";
      }
    ];
    services.irohMesh.configFile = toml;
    environment.systemPackages = [ cfg.package ];
    boot.kernelModules = [ "tun" ];
    networking.networkmanager.unmanaged = lib.mkIf config.networking.networkmanager.enable [
      "interface-name:${iface}"
    ];
    systemd.services.iroh-mesh = lib.mkIf (builtins.hasAttr cfg.nodeName nodes) {
      description = "Wiresneak mesh on ${iface}";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      preStart = ''
        set -o pipefail
        if ! ${exe} pubkey < "$CREDENTIALS_DIRECTORY/identity" | ${pkgs.gnugrep}/bin/grep -Fxq ${local.publicKey}; then
          echo "irohMesh: private key does not match the configured local public key" >&2
          exit 1
        fi
      '';
      serviceConfig = {
        Type = "notify";
        # Peer path discovery can learn TUN addresses even when filtered from publication.
        # Never carry the daemon's own UDP sockets through the tunnel it provides.
        IPAddressDeny = [ subnet ];
        ExecStart = "${exe} serve ${toml} ${iface}";
        # The daemon sends READY after creating the TUN device, still down.
        ExecStartPost = [
          "${ip} address add ${local.address}/${prefix} dev ${iface} noprefixroute"
          "${ip} link set dev ${iface} up"
        ]
        ++ map (peer: "${ip} route add ${peer.address}/32 dev ${iface} src ${local.address}") peers;
        LoadCredential = "identity:${cfg.privateKeyFile}";
        DynamicUser = true;
        AmbientCapabilities = [ "CAP_NET_ADMIN" ];
        CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
        DevicePolicy = "closed";
        DeviceAllow = [ "/dev/net/tun rw" ];
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        Restart = "on-failure";
        RestartSec = 5;
      };
    };
  };
}
