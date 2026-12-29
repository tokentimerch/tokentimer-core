# Set up single sign-on

Core supports one active SSO provider per installation, either OIDC or SAML. A system administrator can choose **Set up single sign-on for my team** in the setup guide or open **System Settings → Single Sign-On (SSO)** to manage providers and policies. Use public HTTPS origins for `API_URL` and `APP_URL`. Route both `/auth` and `/api` to the API. Keep a verified local administrator for recovery and test the active provider in a private window.

## Connect a provider

Before entering a secret, check the [API keyring and network settings](../CONFIGURATION.md#single-sign-on). Use the [provider configuration notes](#provider-configuration-notes) for your identity provider (IdP). Keep your local administrator session open while testing.

- For **OIDC**, register the exact `/auth/oidc/<slug>/callback` URL on a confidential authorization-code client. Enable PKCE S256, request `openid profile email`, and enter the exact discovery issuer, client ID, and client secret. Configure the IdP for `client_secret_basic` and RS256-signed ID tokens. For providers that implement OIDC RP-Initiated Logout, register `${APP_URL}/login` and set `SSO_POST_LOGOUT_REDIRECT=true` if you want the IdP to return users there.
- For **SAML**, start by registering the SP entity ID and POST ACS shown in the wizard. Import the IdP metadata and configure the IdP to sign the assertion and provide a stable NameID and an email attribute. The metadata can advertise Redirect or POST for sending the AuthnRequest. Once the provider is enabled and ready, get SP metadata at `/auth/saml/<slug>/metadata`. Keep the default `validate_in_response_to=always` to bind the response to the browser that started sign-in. Application logout ends the local session.

If the provider has a SAML decryption key, configure the IdP to sign **both the response and the assertion** before upgrading. This applies even when the IdP sends an unencrypted assertion.

In **Advanced**, add the matching public **SP signing certificate** to export metadata for signed requests. To advertise encryption, add a separate public **SP encryption certificate** (`decryption_cert`) matching the decryption key. Leave it blank for manual setup at the IdP. If metadata returns HTTP 409, check that each certificate matches its own key. Download the XML again after rotating a certificate. Test sign-in before enforcing SSO. Keycloak 26.8.1’s default RSA-OAEP-11 transport for encrypted assertions is unsupported.

Select **Save and run test** to save changes and check connectivity. **Test** checks the existing settings. A successful connection does not confirm which workspace a user can open. Review [Default workspace access](roles.md#default-workspace-on-join) and [group mappings](#map-groups-and-recover-access) before enabling sign-in.

## Map groups and recover access

In **Single Sign-On (SSO)**, map a group to Viewer or Workspace Manager for a workspace, or grant System Admin globally. Preview a sample claim in the provider editor’s Group mapping simulator. Removing a mapping revokes unmatched SSO-managed workspace memberships at the next sign-in only when `SSO_STRICT_MEMBERSHIP_SYNC` is enabled. It defaults off. Remove a System Admin grant explicitly in **Workspaces → Members**. That person then loses the Manager access that the role automatically gave them since version 0.24.0. [Older access may stay](administration.md#former-system-administrators). People they invited keep theirs. Take the person out of the mapped IdP group first, or their next sign-in grants the role again.

Changing an SSO member's role in **Workspaces → Members** makes that membership manual. Group mappings then no longer update or remove it, even with strict sync. To return it to SSO, remove the member and ask them to sign in again.

A SAML response that lists more than about 1,000 groups can be refused with the audit reason `message_refused`. Have your identity provider send only the groups that you map.

The provider slug and subject identify a returning user. Keep the slug stable. Local-account email linking is disabled by default, and sign-in then refuses an existing local email with `local_account_exists_auto_link_disabled`.

If enabled with `SSO_ALLOW_AUTO_LINK_LOCAL_ACCOUNTS`, OIDC requires an IdP-verified email. SAML trusts the signed assertion for linking, so enable it only when the IdP controls the email claim.

To accept a pending workspace invitation during SSO sign-in, the IdP must send the exact invited email and its verification claim. With strict sync off, an unmapped user without membership or an eligible invitation joins an existing Default or the sole legacy workspace as Manager. Private IdP addresses stay blocked until `SSO_ALLOWED_IDP_CIDRS` lists them. Test the expected access with an ordinary user and the local recovery administrator.

## Change or retire a provider

Create a new provider to change the OIDC issuer after accounts have linked. Disable the current provider before enabling its replacement. If an adopted database has multiple enabled providers, Core pauses SSO until a local recovery administrator selects one in **SSO Providers**. GitOps leaves every provider enabled when that administrator does not exist. After the selection, the other providers are disabled, and their settings and identity links are retained.

Preview access changes in the provider editor. To delete a used provider, keep a working local administrator and explicitly choose how to handle provider-managed memberships and linked identities. Existing manually managed memberships stay in place. People who were System Admin only through this provider lose the role and the Manager access that it automatically gave them since version 0.24.0. [Older access may stay](administration.md#former-system-administrators). People they invited keep theirs.

See [provider configuration notes](#provider-configuration-notes) and [deployment, key rotation and rollback](../CONFIGURATION.md#single-sign-on).

### Provider configuration notes

**Keycloak is the reference integration.** For OIDC, use the realm issuer `https://idp.example.com/realms/<realm>`, enable client authentication and Standard flow, and register the displayed redirect URI. For SAML, create a SAML client with the displayed SP entity ID and POST ACS, enable signed assertions, and import the SAML IdP metadata with the realm signing certificate. Map email and a stable NameID for the test user. Verify the resulting TokenTimer account, workspace and logout in a fresh browser session.

| Provider | Configuration notes |
| --- | --- |
| [authentik](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/#oauth-20-endpoints-and-bindings) | Use Generic OIDC with the application issuer, including its slug and trailing slash. Prefer discovery. If you need manual endpoints, copy them from the provider. Authorization, token, and UserInfo use the shared `/application/o/` base. JWKS uses the application slug. |
| [ZITADEL](https://zitadel.com/docs/guides/integrate/retrieve-user-roles) | Use Generic OIDC with the instance issuer and a confidential Web application. For group-to-role mappings, configure the IdP to emit the relevant role names in a string or string-array claim and map that claim. |
| [GitLab CE and GitLab.com](https://docs.gitlab.com/integration/openid_connect_provider/#shared-information) | Use Generic OIDC and the instance root as issuer. Register a confidential OAuth application with `openid profile email` and verify the user has a public email configured so GitLab sends the required email claim. Map full group paths from the ID token’s `groups` claim. |
| [Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims) | Use a tenant-specific v2 issuer for OIDC. For SAML, set the displayed Reply URL and Identifier and configure Entra to sign the assertion. Verify the expected email, stable subject, and mapped claim. Entra can omit groups for overage, so check app-assigned groups or a mapped app-role claim when needed. |
| [Okta](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/) | Use the tenant URL for the org authorization server or copy the exact custom issuer from discovery. For OIDC, leave **Request groups for role mapping** selected and configure a `groups` ID-token claim. On the org server, use **Equals** with the exact group name. For SAML, register the exact HTTPS POST ACS and audience, import Okta metadata, and limit the `groups` attribute to the groups you map. In Okta Identity Engine’s **Attribute statements** editor, use `user.getGroups({"group.profile.name": "TokenTimer Viewers", "operator": "EXACT"}).![profile.name]` for `groups`, replacing `TokenTimer Viewers` with your exact group name. Verify the test user’s assignment to each Okta app. |
| [Auth0](https://auth0.com/docs/get-started/applications/application-settings) | Use a Regular Web Application with Basic token endpoint authentication and RS256. Preserve the discovery issuer, including its trailing slash. For role mappings, emit a namespaced string-array claim in the ID token and map its full name. |
| [Google Workspace](https://developers.google.com/identity/openid-connect/reference) | Use a confidential Web application. Standard Google OIDC supplies identity claims and email verification but does not emit Workspace groups. Check the access assigned to an ordinary user under your installation policy. |
| [Amazon Cognito](https://tokentimer.ch/docs/enterprise/sso/aws-cognito) | Use Generic OIDC with the exact user-pool discovery issuer and a confidential authorization-code app client. Allow `openid`, `profile`, and `email` under the app client's **Login pages** and set **Groups** to `cognito:groups`. Leave **End Session URL** blank. Signing out returns to TokenTimer’s sign-in page and the Cognito session can remain active. |
| [AD FS](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/technical-reference/the-role-of-claims) and [SimpleSAMLphp](https://simplesamlphp.org/docs/stable/simplesamlphp-idp.html) | Use Generic SAML. Configure the relying party with the displayed POST ACS and entity ID, emit a stable NameID and email, then import IdP metadata and verify a signed assertion. |

If `client_secret_decryptable` fails, re-enter the OIDC client secret and run the check. If it still fails, check the API replicas’ [SSO keyring](../CONFIGURATION.md#single-sign-on).

For manual OIDC endpoints, check the hints in the provider editor’s advanced options and compare them with your tenant’s discovery document. After the connectivity check, sign in as a regular user, verify the actual account and workspace role, and sign out. If you use SSO invitations, verify redemption separately with a mailbox claim the IdP marks as verified.

[Return to accounts and invitations](../AUTHENTICATION.md)
