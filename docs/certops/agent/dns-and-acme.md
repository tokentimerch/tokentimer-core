# Issue a certificate with DNS and ACME

<a id="dns-and-acme-configuration"></a>

The certificate authority (CA) checks that you control each name before it issues a certificate. The agent supports two checks:

| | DNS-01 (default) | HTTP-01 |
|---|---|---|
| What the agent publishes | A TXT record | A file in a directory your web server already serves |
| What you need | A DNS provider API credential on the agent host | Port 80 open to the CA for every name |
| Wildcard certificates | Yes | No |
| Supported setup | Linux or Windows, `certbot` or `acme.sh` | Linux, `certbot`, certificates installed as files |

For either check, configure the CA endpoint and local command profile before requesting issuance. The agent does not pass `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` to the ACME client or DNS hook. Configure private CA trust for those programs separately.

If another ACME client or cert-manager already handles HTTP-01, it stays responsible for its own renewals. Connect its public certificate results through the [executor or controller workflow](https://tokentimer.ch/docs/self-hosted/certops/acme-challenges). TokenTimer does not run or configure that client. The agent has no TLS-ALPN-01 support.

## Request your first certificate

Follow the [self-hosted Cloudflare walkthrough](https://tokentimer.ch/docs/self-hosted/runbooks/certops-cloudflare-worked-example) or the [Cloud walkthrough](https://tokentimer.ch/docs/cloud/runbooks/certops-cloudflare-worked-example) for installation, credentials, `config.json` and the job payload. See [ACME client troubleshooting](dns/troubleshooting.md#check-the-acme-client) for certbot registration and chain paths.

## Use HTTP-01 through a webroot

You need agent 0.24.0 or later, `certbot` and a web server on the same Linux host. Every name in the certificate must already answer on public port 80. The agent does not open port 80 or change the web server configuration. This setup is tested on Ubuntu 24.04 with Certbot 4.2.0 and a test CA. On another distribution or with a public CA, start with one certificate.

A certificate uses one webroot, so this directory must serve the check for all its names. If another server answers for a name on port 80, such as a reverse proxy or a load balancer, it must forward `/.well-known/acme-challenge/` to the web server on the agent's host.

1. Give the agent access to the site's directory with an installer option, for example `--acme-webroot /var/www/html`. For a new agent, add it to the [install command](install-linux.md#install-and-run). For an existing agent, run the [installer](linux/installer.md#installer-flags) again with your original options and this one. The installer creates `.well-known/acme-challenge` there and lets the agent write to that directory only. Use the real path, without symbolic links. Do not use `--write-path` for a website: it changes the directory owner and the site can return 403.
2. Add the directory to `/opt/tokentimer-agent/state/config.json` under a name you choose, and allow that name. Keep your other settings, and keep this directory out of `policy.allowedPaths`. If your file already has a `policy` or `acmeWebroots` block, add only the missing lines inside it. Never add a second block with the same name: the agent uses the last one and ignores your earlier settings.

   ```json
   {
     "acmeWebroots": {
       "public-site": { "path": "/var/www/html", "domains": ["example.com"] }
     },
     "policy": { "allowedWebroots": ["public-site"] }
   }
   ```

   `domains` lists the names this directory may validate. Each entry includes its subdomains. Then restart the agent:

   ```sh
   sudo systemctl restart tokentimer-agent
   ```

3. Check the site from outside your network. This must print `ok`:

   ```sh
   echo ok | sudo tee /var/www/html/.well-known/acme-challenge/test
   curl -kL http://www.example.com/.well-known/acme-challenge/test   # from another network
   sudo rm /var/www/html/.well-known/acme-challenge/test
   ```

4. Create an **Issue** job and select this agent, or choose **Set up automatic renewal** on an existing certificate. Set **Domain validation** to **HTTP-01** and enter the **Webroot name**, here `public-site`. After a successful run, TokenTimer renews the certificate the same way.

The guided setup and AI assistants request new certificates with DNS-01 only.

### Fix a failed HTTP-01 check

The job error starts with one of these codes. A failed run leaves the installed certificate in place.

| Code | Cause | What to do |
|---|---|---|
| `HTTP01_PORT80_UNREACHABLE` | The CA could not connect | Open inbound TCP port 80 to the server the name points to: this host, or the reverse proxy in front of it |
| `HTTP01_CHALLENGE_NOT_SERVED` | The site returned another response | Check the directory, redirects, login pages and load balancer |
| `HTTP01_DNS_LOOKUP_FAILED` | The name does not resolve publicly | Correct the A or AAAA record |
| `HTTP01_CAA_DENIED` | A CAA record forbids this CA | Allow the CA in the CAA record |
| `HTTP01_DOMAIN_NOT_ALLOWED` | A name in the certificate is not covered by `domains` for this webroot | Add the name to `acmeWebroots`, then restart the agent |
| `HTTP01_CLIENT_BUSY` | Another Certbot run is active on this agent | Wait for it to finish |
| `HTTP01_WEBROOT_*` | The agent cannot use the directory | Follow the message. If access is missing, re-run the installer with all its [original options](linux/installer.md#installer-flags) and `--acme-webroot` |

After you fix the cause, TokenTimer [retries an automatic renewal](operations.md#recover-a-failed-job) by itself. Start the renewal again yourself if the job was rejected: `HTTP01_DOMAIN_NOT_ALLOWED`, `HTTP01_WEBROOT_NOT_ALLOWED` and `HTTP01_WEBROOT_OVERLAP`.

### Change the check of an existing certificate

A renewal profile keeps the check it was created with. To switch in either direction, **Detach** the profile, then use **Set up automatic renewal** with the other check. The installed certificate stays in place, but automatic renewal is off until the new setup succeeds. Before you detach, make sure the certificate is installed in one location and its profile was not edited: [setup cannot finish otherwise](../../adr/0020-certops-acme-http01-webroot.md#changing-the-challenge-later).

## DNS-01 providers

[Protect the credentials file](dns/configuration.md#protect-the-credentials-file) · [Match a zone to a provider](dns/configuration.md#match-a-zone-to-a-provider) · [Provider settings and required fields](dns/providers.md#zone-access) · [DNS propagation and errors](dns/troubleshooting.md)

## Check an ACME directory

[Check the directory from the API](dns/configuration.md#check-the-directory-from-the-api).

## Use External Account Binding

Some CAs register an ACME account only with a key ID and an HMAC key. With acme.sh 3.1.2 or 3.1.3, use an agent later than 0.24.0.

1. Save both values in a [protected file](dns/configuration.md#protect-the-credentials-file) on the agent host: `{ "eabKid": "<key ID>", "eabHmacKey": "<HMAC key>" }`.
2. In `config.json`, add `"acmeAccounts": { "my-ca": { "credentialsFile": "<absolute path>" } }` and restart the agent.
3. Create an **Issue** job for this agent and fill in the fields. Then switch **Payload** to **JSON** and add `"eabRef": "my-ca"`. For acme.sh, also add `"acmeKind": "acme.sh"`.

Renewals reuse the registered account. With acme.sh, new values in the file register a new account.

After `ACME_ACCOUNT_REGISTRATION_FAILED` or `ACME_EAB_CREDENTIALS_INVALID`, correct the file and create the issue job again. TokenTimer [retries an automatic renewal](operations.md#recover-a-failed-job) by itself, except for **Windows Certificate Store only** jobs, which need manual recovery.

Certbot receives the HMAC key as an argument, visible in the process list while it runs. acme.sh passes it only to a short `openssl` command, when it registers the account.

## Windows ACME store-only issuance

[Check Windows Store prerequisites and job fields](dns/configuration.md#windows-certificate-store).

## ACME gateway in front of AD CS

Linux hosts, and Windows hosts that are not domain-joined, do not enroll from AD CS over DCOM. The native path is a domain-joined Windows agent that can reach the CA. Put AD CS enrollment on that agent, or keep an ACME gateway in front of AD CS for the other hosts.

For the gateway path, use a gateway your CA already trusts and point the agent at it with the DNS-01 path above. TokenTimer still does not store CA credentials. The gateway is yours. This product does not ship one, and configuring the gateway does not enable AD CS enrollment.

See [Microsoft AD CS](adcs.md) for the native Windows path. The agent contacts a CA only when a local enrollment rule names that CA and template.

## Related

[Agent overview](../agent.md) · [Configuration](configuration.md) · [Microsoft AD CS](adcs.md) · [Operations](operations.md)
