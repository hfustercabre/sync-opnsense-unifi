# TLS certificates

[← README](../README.md)

The setup tests each address before it sends a key or password. `--setup` says the result before it asks for them, the panel
once it has connected.

- **The certificate is valid for that address:** the setup writes `verify_tls = true`, and it is checked from then on.
- **It isn't, for example because it is self-signed:** the setup says so and writes `verify_tls = false`, which `--check`
  notes. Any certificate is then accepted. A device on the LAN that gets between the sync and a server (ARP or DNS spoofing)
  could read the OPNsense key and secret and the UniFi key or password, and answer in the server's place.

## Checking a self-signed certificate

1. Save the server's certificate, or the CA that signed it, as a PEM file. You can get it from the browser's certificate
   viewer or from OPNsense's System → Trust.
2. Set `verify_tls = "<the file's full path>"` in that server's section. Where the file has to be:
   [Docker](install.md#notes-for-docker), [LXC](install.md#notes-for-lxc), [OPNsense](install.md#notes-for-opnsense),
   [container image](container-image.md#how-it-runs).
3. Write the `url` with a name the certificate holds. An IP address works only if the certificate lists it.
4. Run `--check`.

A Docker container trusts only its own list of CAs, so it can refuse a certificate the setup found valid on the host. Give
it the CA file.

## OPNsense's own certificate

It names only the firewall's full name, not its address. It lasts 397 days and isn't renewed by itself: renew it before
then, and save the new one in the file. If you use a certificate from your own CA (System → Trust) and put that CA's file in
`verify_tls`, a renewed one needs nothing here.

## Python 3.13 and later

These check certificates more strictly (an Authority Key Identifier, critical Basic Constraints), and the Docker image has
one of them. A home-made certificate that worked on 3.11 can be refused; make a new one. UniFi's own (`unifi.local`) can be
refused too, even as its own CA file: give UniFi another certificate, or leave `verify_tls = false`.

## Behind a reverse proxy

If the proxy has a valid certificate, `verify_tls = true` works with the proxy's name in `url`. This hasn't been tested
through a proxy yet.
