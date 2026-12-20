{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  mesh = config.services.irohMesh;
  cfg = mesh.relay;
  keys = map (node: node.publicKey) (builtins.attrValues mesh.network.nodes);
  settings = (pkgs.formats.toml { }).generate "iroh-relay.toml" {
    http_bind_addr = "127.0.0.1:${toString cfg.port}";
    enable_quic_addr_discovery = false;
    enable_metrics = true;
    metrics_bind_addr = "127.0.0.1:${toString cfg.metricsPort}";
    access.allowlist = keys;
  };
  upstream = "http://127.0.0.1:${toString cfg.port}";
in
{
  options.services.irohMesh.relay = {
    enable = lib.mkEnableOption "an HTTPS relay restricted to the configured mesh identities";
    domain = mkOption {
      type = types.strMatching "[a-zA-Z0-9.-]+";
      description = "Public relay hostname.";
    };
    useACMEHost = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Existing ACME certificate name, or null to request a new one.";
    };
    package = mkOption {
      type = types.package;
      default = pkgs.iroh-relay;
      defaultText = lib.literalExpression "pkgs.iroh-relay";
      description = "Iroh relay server with endpoint ID allowlist support.";
    };
    port = mkOption {
      type = types.port;
      default = 3340;
      description = "Loopback HTTP port.";
    };
    metricsPort = mkOption {
      type = types.port;
      default = 9334;
      description = "Loopback metrics port.";
    };
    configFile = mkOption {
      type = types.path;
      readOnly = true;
      description = "Generated allowlisted relay configuration.";
    };
  };
  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = mesh.enable && keys != [ ];
        message = "irohMesh: the relay requires a configured mesh.";
      }
      {
        assertion = cfg.port != cfg.metricsPort;
        message = "irohMesh: relay and metrics ports must differ.";
      }
      {
        assertion = lib.versionAtLeast cfg.package.version "1.4.0";
        message = "irohMesh: use iroh-relay 1.4 or newer for allowlist support.";
      }
    ];
    services.irohMesh.relay.configFile = settings;
    systemd.services.iroh-relay = {
      description = "Private iroh mesh relay";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      environment.RUST_LOG = "warn";
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} --config-path ${settings}";
        Restart = "on-failure";
        RestartSec = 3;
        DynamicUser = true;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        CapabilityBoundingSet = "";
        MemoryMax = "256M";
        TasksMax = 128;
      };
    };
    services.nginx.enable = lib.mkDefault true;
    services.nginx.virtualHosts.${cfg.domain} = {
      forceSSL = true;
      enableACME = cfg.useACMEHost == null;
      inherit (cfg) useACMEHost;
      locations."= /relay" = {
        proxyPass = upstream;
        proxyWebsockets = true;
        extraConfig = ''
          proxy_buffering off;
          proxy_read_timeout 1h;
          proxy_send_timeout 1h;
        '';
        recommendedProxySettings = false;
      };
      locations."= /ping".proxyPass = upstream;
      locations."/".return = "404";
    };
  };
}
