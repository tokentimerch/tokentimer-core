# Linux certificate directories and service reloads

For service reload, install polkit with JavaScript-rule support 0.106 or newer, as on Ubuntu 24.04. Ubuntu 22.04's default polkit 0.105 cannot enforce the agent's scoped reload grant. The installer rejects that backend before changing the installation. It does not add a broad sudo or legacy `.pkla` permission. Discovery and file-only delivery do not need reload authorization.

## Certificate directories

Pass `--write-path` for each dedicated certificate directory. The installer creates the directory, sets mode `0750` and gives ownership to `tokentimer-agent`. Never pass [OS trust store directories](installer.md#os-trust-store) to this flag.

The systemd sandbox and filesystem must both allow writes. Check ownership of files you place there yourself. If needed, grant directory access with `setfacl -m u:tokentimer-agent:rwx /etc/nginx/certs`. Include the destination and key directory in [`policy.allowedPaths`](../configuration.md#config-reference-configjson).

## nginx reload

`nginx -t` fails for the unprivileged agent user (it cannot open `/run/nginx.pid`),
so the agent cannot validate nginx itself. Use these two profiles instead, with
`--reload-service nginx` on the installer:

```json
"allowedCommands": {
  "nginx-validate": { "argv": ["/usr/bin/systemctl", "is-active", "--quiet", "nginx"] },
  "nginx-reload": { "argv": ["/usr/bin/systemctl", "reload", "nginx"] }
}
```

The validate profile only checks that the unit is running. The stock nginx unit
reloads without testing the configuration, so add a one-time drop-in that tests
it as root first (and pauses one second so the new workers serve before a
served-certificate check):

```sh
sudo mkdir -p /etc/systemd/system/nginx.service.d
sudo tee /etc/systemd/system/nginx.service.d/tokentimer-reload.conf <<'EOF'
[Service]
ExecReload=
ExecReload=/usr/sbin/nginx -t -q -g "daemon on; master_process on;"
ExecReload=/usr/sbin/nginx -g "daemon on; master_process on;" -s reload
ExecReload=/usr/bin/sleep 1
EOF
sudo systemctl daemon-reload
```

## Reload Apache or HAProxy

A configuration test run as the unprivileged agent user fails as soon as the configuration loads a key or PEM that only root can read (for example Debian's `default-ssl` site or a PEM folder under `/etc/haproxy`). The validate command therefore only checks that the unit is running, and the unit's own reload tests the configuration as root and refuses a broken one. Install with `--reload-service apache2` or `--reload-service haproxy` and add the matching pair to `policy.allowedCommands`:

```json
"apache2-validate": { "argv": ["/usr/bin/systemctl", "is-active", "--quiet", "apache2"] },
"apache2-reload": { "argv": ["/usr/bin/systemctl", "reload", "apache2"] },
"haproxy-validate": { "argv": ["/usr/bin/systemctl", "is-active", "--quiet", "haproxy"] },
"haproxy-reload": { "argv": ["/usr/bin/systemctl", "reload", "haproxy"] }
```

The issue request's `target.keyPath` decides where the private key is written. Keep it in a `--write-path` folder. HAProxy loads `<crt>.key` by itself when the file in `bind ... ssl crt` holds no key (HAProxy 2.8).

[Installer flags](installer.md#installer-flags) · [Verify the live certificate](../../verify-live-service.md) · [Linux installation](../install-linux.md)
