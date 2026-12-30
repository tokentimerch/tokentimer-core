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

1. Add `--acme-webroot /var/www/html` to the [install command](install-linux.md#install-and-run). For an existing agent, run the [installer](linux/installer.md#installer-flags) again with your original options and this one. Include `--write-path` for the certificate directory. Using it for a website changes ownership and can cause a 403. Use a real path without spaces or symbolic links. The installer grants write access inside the site only for `.well-known/acme-challenge`.
2. Merge these settings into `/opt/tokentimer-agent/state/config.json`. Preserve existing [policy](configuration.md#local-policy) entries. Allow Certbot in `allowedCommands`, the CA URL in `allowedCaEndpoints` and the certificate and key directories in `allowedPaths`. Keep the webroot outside those paths.

   ```json
   {
     "acmeWebroots": {
       "public-site": { "path": "/var/www/html", "domains": ["example.com"] }
     },
     "policy": { "allowedWebroots": ["public-site"] }
   }
   ```

   Each `domains` entry covers its subdomains. For a signed dry run, set `execution.enabled` and `execution.dryRun` to `true`. Review the plan before setting `execution.dryRun` to `false` for real jobs. Restart after each change.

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
| `HTTP01_STATE_LOCK_FAILED` | The agent could not lock Certbot's state directory | Check write access and free space there |
| `HTTP01_WEBROOT_*` | The agent cannot use the directory | Check that `tokentimer-agent` can traverse every parent directory, enter `.well-known` and write inside `acme-challenge`. If access is missing or the filesystem refuses the ACL, review permissions with the host administrator. Keep the rest of the site protected. |

Check the CA order before starting another job. Retry a failed first **Issue** or a rejected job manually after fixing the cause and confirming no certificate was issued. TokenTimer [retries eligible automatic renewals](operations.md#recover-a-failed-job) up to seven times.

### Change the check of an existing certificate

A renewal profile keeps the check it was created with. To switch in either direction, **Detach** the profile, then use **Set up automatic renewal** with the other check. The installed certificate stays in place, but automatic renewal is off until the new setup succeeds. Before you detach, make sure the certificate is installed in one location and its profile was not edited: [setup cannot finish otherwise](../../adr/0020-certops-acme-http01-webroot.md#changing-the-challenge-later).

## DNS-01 providers

[Protect the credentials file](dns/configuration.md#protect-the-credentials-file) · [Match a zone to a provider](dns/configuration.md#match-a-zone-to-a-provider) · [Provider settings and required fields](dns/providers.md#zone-access) · [DNS propagation and errors](dns/troubleshooting.md)

## Check an ACME directory

[Check the directory from the API](dns/configuration.md#check-the-directory-from-the-api).

## Windows ACME store-only issuance

[Check Windows Store prerequisites and job fields](dns/configuration.md#windows-certificate-store).

## ACME gateway in front of AD CS

Linux hosts, and Windows hosts that are not domain-joined, do not enroll from AD CS over DCOM. The native path is a domain-joined Windows agent that can reach the CA. Put AD CS enrollment on that agent, or keep an ACME gateway in front of AD CS for the other hosts.

For the gateway path, use a gateway your CA already trusts and point the agent at it with the DNS-01 path above. TokenTimer still does not store CA credentials. The gateway is yours. This product does not ship one, and configuring the gateway does not enable AD CS enrollment.

See [Microsoft AD CS](adcs.md) for the native Windows path. The agent contacts a CA only when a local enrollment rule names that CA and template.

## Related

[Agent overview](../agent.md) · [Configuration](configuration.md) · [Microsoft AD CS](adcs.md) · [Operations](operations.md)
