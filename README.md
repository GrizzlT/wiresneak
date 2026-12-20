# Wiresneak

- Ever wanted to write a simple static config the way [Wireguard](https://wireguard.com/) allows you to?
- Ever got stuck with Wireguard because you don't have a public IP address and didn't wanna port forward?
- Ever heard of [Iroh](https://iroh.computer/)'s p2p technology but can't find a simple project that doesn't add a ton of access control features on top of a simple IP tunnel (*and thus force you to designate at least one machine for coordination*)?

Well, I know I have.

## What's in this project?

This project is meant to be very simple - nothing more. It assumes you know how to properly organize a firewall and that don't need to manage access control in the tunnel.
It assumes you already know who is allowed to connect to whom and that you will simply manage this with a list of allowed IPs in the configuration file.
It assumes you have a way to create/generate these configuration files for all of your machines and to deploy them.

It does not assume that you will only need 1 tunnel. It does not assume you want magic DNS over this tunnel. It assumes you simply want an IP tunnel between 2 or more devices that automatically performs NAT traversal.

This project is a very small piece of glue around `tun-rs` and `iroh`, only filtering based on public key and ip addresses similar to Wireguard's cryptorouting. Use at your own risk.

**It has only been designed for and tested on Linux.**

## NixOS: share one topology between hosts

Add this flake as an input named `wiresneak` and include
`wiresneak.nixosModules.default` in each host's module list. The flake also
provides packages for `x86_64-linux` and `aarch64-linux`.

Generate a separate identity for each host. From a checkout of this project,
run the following once per host, using a fresh private directory outside the
repository for each key:

```sh
nix build .#wiresneak
umask 077
keydir=$(mktemp -d)
./result/bin/wiresneakd genkey > "$keydir/identity"
./result/bin/wiresneakd pubkey < "$keydir/identity"
printf 'Private key file: %s\n' "$keydir/identity"
```

Store the private key securely before the temporary directory is cleared.
Only the public key printed by `pubkey` belongs in the shared configuration.

Create `network.nix` in your NixOS configuration. Replace the documentation
subnet and addresses with an unused network and the placeholders with each
host's lowercase hex public key. Use the same file on every host:

```nix
{
  subnet = "192.0.2.0/24";
  nodes = {
    alpha = { address = "192.0.2.1"; publicKey = "ALPHA_PUBLIC_KEY"; };
    beta = { address = "192.0.2.2"; publicKey = "BETA_PUBLIC_KEY"; };
  };
}
```

On each host, provision its private key as a root-only file before service
startup, then configure the module:

```nix
{
  services.irohMesh = {
    enable = true;
    network = import ./network.nix;
    privateKeyFile = "/run/secrets/wiresneak";
  };
}
```

The interface defaults to `mesh0`. The local node name defaults to the hostname;
set `services.irohMesh.nodeName` if it differs from the entry in `network.nix`.
Use a runtime path string, not a Nix path literal, to keep the private key out
of the Nix store. systemd loads it as a credential and the service checks it
against the selected public key before starting. Restart `iroh-mesh.service`
when rotating the key.

The module gives each other node its own /32 route and AllowedIPs entry. It
neither replaces the default route nor opens firewall ports. Any local service
listening on all interfaces may be reachable if permitted by the host firewall.
Rebuild every member when adding or removing a peer. Changes restart the
service and interrupt active traffic. For services that bind the mesh address,
order them after `iroh-mesh.service` and add a dependency on it. Startup means
the interface is configured, not that each remote peer is reachable.

Inspect `systemctl status iroh-mesh` and `ip route show dev mesh0`. The daemon
uses the default iroh discovery and relay infrastructure. No mesh member has
to act as a hub. This does not guarantee direct paths through every NAT.

`nix flake check` builds the daemon and checks a three-node topology locally.
It does not contact external peers or modify the networking of the build host.

## Preferred HTTPS relays and public fallback

To prefer your own relay, add this attribute alongside `nodes` in `network.nix`:

    relays = {
      servers.primary.url = "https://iroh.example.org";
      usePublicRelays = true;
    };

On the relay host only:

    services.irohMesh.relay = {
      enable = true;
      domain = "iroh.example.org";
      useACMEHost = "example.org";
    };

Point DNS to the host, provide an existing ACME certificate covering the name
(or omit useACMEHost to request one), and make nginx HTTPS reachable. Use
an iroh-relay package >= 1.4. The relay accepts only endpoint IDs from nodes.
The /ping health check is public; HTTP and metrics backends bind to loopback
(3340 and 9334). Rebuild the relay when changing membership.

Standalone TOML uses RelayURLs (array of HTTPS origins) and UsePublicRelays
(default true) under Interface. With no custom servers, clients use n0.
Otherwise iroh picks within the configured pool first. After about 10s
without a private home connection, or on authentication denial, clients
switch to n0 unless disabled. They check /ping every 30s and retry the
private pool on success, backing off repeated connection failures up to 10min.
A successful ping is not proof of authorization. Switching can interrupt
relayed traffic. Direct paths do not require forwarding via the relay.

Custom HTTPS servers do not provide QUIC address discovery, which may limit
NAT traversal. Default iroh discovery is still used. Disabling public home
relays does not isolate discovery or prevent contact with a peer's public
relay. Relays can observe endpoint IDs and traffic metadata, not plaintext.
Check journalctl -u iroh-mesh for home_relay, relay_pool and peer path events.
