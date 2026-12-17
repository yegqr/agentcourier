# Relay as a server service

Runs `agentcourier relay` on a Linux server as a hardened systemd service, for members who reach it through a
Cloudflare tunnel. The relay forwards end-to-end encrypted traffic between its members and cannot read it.

- Own system user `agentcourier-relay`; it sees only its state folder `/var/lib/agentcourier-relay` (mode 0700).
- Listens only on loopback: TCP `127.0.0.1:7400` and WebSocket `127.0.0.1:7401` (paths `/` and `/relay`).
- The private key exists only as an encrypted systemd credential, `/etc/credstore.encrypted/agentcourier-relay.key`
  (`LoadCredentialEncrypted=`); it is never stored in plain form and reaches only this service.
- At start the relay writes its public key to `relay.pub` in its state folder, so admin commands work without the key.
- Strong sandbox (no capabilities, read-only system, no home folders, loopback-only network, system call filter);
  `systemd-analyze security agentcourier-relay` rates it about 1.1 ("OK").
- No admin panel: admin is done over SSH with the commands below.

## Install or update

Build the binary (`cargo build --release`), then on the server:

```sh
sudo deploy/relay/install.sh --dry-run target/release/agentcourier   # prints every step, changes nothing
sudo deploy/relay/install.sh target/release/agentcourier
```

The script is safe to run again. It creates the user and state folder, copies the binary to
`/usr/local/bin/agentcourier`, makes a key and encrypts it with `systemd-creds` (only when the credential does not
exist yet; the plain key lives in `/run` for a moment and is then shredded), installs and (re)starts the unit, and
prints the sandbox score and the health check. An existing key is never replaced.

## Admin over SSH

Commands run as the relay user, with its state folder as home. They never read the private key.

```sh
# one-time code for a member (valid 10 minutes, works once); give the address members use
sudo -u agentcourier-relay env AGENTCOURIER_HOME=/var/lib/agentcourier-relay agentcourier relay invite NAME wss://relay.example.com
# who may use the relay
sudo -u agentcourier-relay env AGENTCOURIER_HOME=/var/lib/agentcourier-relay agentcourier relay members
# cut a member off (within 30 seconds, open connections included)
sudo -u agentcourier-relay env AGENTCOURIER_HOME=/var/lib/agentcourier-relay agentcourier relay remove NAME
```

The member runs `agentcourier relay join <code>` on their machine.

## Cloudflare tunnel

Point a public hostname of the tunnel at the WebSocket port. In the cloudflared config:

```yaml
ingress:
  - hostname: relay.example.com
    service: http://127.0.0.1:7401
  - service: http_status:404
```

Members then use `wss://relay.example.com` (path `/`). On a hostname shared with other services, route the path
`/relay` to `http://127.0.0.1:7401` and invite with `wss://example.com/relay`. The TCP port 7400 stays private.

### Behind nginx and a Cloudflare tunnel

When the tunnel sends every site to nginx (origin `https://127.0.0.1:443`), install [nginx.conf](nginx.conf) as a
site with your relay host in `server_name` and a self-signed certificate (the tunnel does not check it):

```sh
sudo install -d -m 0700 /etc/nginx/ssl
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=relay.example.com" \
  -keyout /etc/nginx/ssl/agentcourier-relay.key -out /etc/nginx/ssl/agentcourier-relay.crt
sed 's/relay\.example\.org/relay.example.com/' deploy/relay/nginx.conf | sudo tee /etc/nginx/sites-available/agentcourier-relay
sudo ln -s /etc/nginx/sites-available/agentcourier-relay /etc/nginx/sites-enabled/ && sudo nginx -t && sudo systemctl reload nginx
```

If the server has a port fence for outgoing loopback connections of service users, the relay user needs no port (it
only listens), but the proxy in front (nginx or cloudflared) must be allowed to reach 127.0.0.1:7401.

## Logs and checks

```sh
journalctl -u agentcourier-relay -f            # log: start, members joining, who connects to whom (never content)
systemctl status agentcourier-relay
curl -s http://127.0.0.1:7401/                 # health check: prints "agentcourier relay"
systemd-analyze security agentcourier-relay    # sandbox report
```

## Uninstall

Nothing here is automated. Stop and remove the service:

```sh
sudo systemctl disable --now agentcourier-relay
sudo rm /etc/systemd/system/agentcourier-relay.service
sudo systemctl daemon-reload
```

Only if the relay identity and member list will never be needed again (members would have to join a new relay):

```sh
sudo rm /etc/credstore.encrypted/agentcourier-relay.key
sudo rm -r /var/lib/agentcourier-relay
sudo userdel agentcourier-relay
sudo rm /usr/local/bin/agentcourier    # only if nothing else on the server uses it
```
