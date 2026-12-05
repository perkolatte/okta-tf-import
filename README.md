# okta-tf-import

Generate Terraform `import` blocks for the objects already in your Okta org, so you can bring an existing org under the [okta/okta](https://registry.terraform.io/providers/okta/okta/latest) provider without looking up every ID by hand.

> **Status: early (v0.4).** Tested end to end against a real Okta org (see [Tested](#tested)). Review the output before applying.

## Why

Terraform 1.5+ can generate configuration for existing resources, but it needs an `import` block with the right ID for every object. Okta has no discovery feature for this, so teams either copy IDs out of the Admin Console one by one or never move their org to code. `okta-tf-import` reads the org through the Okta API and writes those blocks for you.

## What it imports

| Kind | Terraform resources |
|---|---|
| `groups` | `okta_group` (Okta-mastered groups only) |
| `group_rules` | `okta_group_rule` |
| `apps` | `okta_app_oauth`, `okta_app_saml`, `okta_app_swa`, `okta_app_three_field`, `okta_app_auto_login`, `okta_app_bookmark`, `okta_app_basic_auth` |
| `app_group_assignments` | `okta_app_group_assignments` (apps with at least one group) |
| `policies` | `okta_policy_signon`, `okta_policy_password`, `okta_policy_mfa`, `okta_app_signon_policy` |
| `policy_rules` | `okta_policy_rule_signon`, `okta_policy_rule_password`, `okta_policy_rule_mfa`, `okta_app_signon_policy_rule` (custom rules, including ones added to Okta's default policies) |
| `network_zones` | `okta_network_zone` |
| `auth_servers` | `okta_auth_server`, `okta_auth_server_default` |
| `auth_server_scopes` | `okta_auth_server_scope` (custom scopes) |
| `auth_server_claims` | `okta_auth_server_claim` (custom claims) |
| `auth_server_policies` | `okta_auth_server_policy`, `okta_auth_server_policy_rule` |
| `authenticators` | `okta_authenticator` |
| `identity_providers` | `okta_idp_oidc`, `okta_idp_saml`, `okta_idp_social`, `okta_idp_saml_key` |
| `users` (only with `--include`) | `okta_user` |
| `group_memberships` (only with `--include`) | `okta_group_memberships` (all current members, `track_all_users`) |

`users` and `group_memberships` are left out unless you name them in `--include`: large orgs have thousands of users, and many teams keep people out of Terraform on purpose. Groups filled by a group rule are skipped for `group_memberships`, so Terraform and the rule don't fight over the member list.

Skipped, with the reason printed: Okta's built-in apps (Admin Console, Dashboard, Workflows, ...) and their sign-in policies, the Everyone and Okta Administrators groups, groups pushed from AD/HR systems, system default policies, rules, zones, scopes and claims, apps whose sign-on mode has no provider resource, and identity providers with no provider resource (smart card, identity verification vendors).

## Quick start

```sh
pip install okta-tf-import

export OKTA_API_TOKEN=...           # a read-only admin token is enough
okta-tf-import --org-url https://your-org.okta.com --provider-file provider.tf

terraform init
terraform plan -generate-config-out=generated.tf
```

Review `generated.tf`, move what you want to keep into your configuration, then `terraform apply` to record the imports in state. Nothing in Okta changes during import.

Options:

```
--out FILE             where to write import blocks (default imports.tf)
--provider-file FILE   also write a provider block for the org
--include KINDS        only these kinds, comma-separated (see --list-kinds);
                       users and group_memberships are only read when named here
--exclude KINDS        skip these kinds
--token-env NAME       environment variable with the token (default OKTA_API_TOKEN)
```

The token is only read from the environment, never from a flag, so it doesn't end up in your shell history.

### OAuth service app (recommended by Okta)

Instead of an API token, you can use an API service app with `private_key_jwt`. Access is limited to the scopes you grant, and each access token expires after an hour. DPoP-bound tokens are supported too.

```sh
pip install "okta-tf-import[oauth]"     # adds the cryptography package for RS256 signing

okta-tf-import --org-url https://your-org.okta.com \
  --client-id 0oa... --private-key-file reader.pem --key-id my-key
```

Set up the app in Okta:

1. Create an **API Services** app, set client authentication to **Public key / Private key**, and add your public key.
2. Optional: turn on **Require DPoP header in token requests**. okta-tf-import notices this from Okta's response, so there's no flag to set.
3. Grant these Okta API scopes: `okta.groups.read`, `okta.apps.read`, `okta.policies.read`, `okta.networkZones.read`, `okta.authorizationServers.read`, `okta.authenticators.read`, `okta.idps.read`, `okta.users.read`.
4. Assign the app the **Read-Only Administrator** role.

A read-only admin can't see Okta's built-in apps (Okta returns 403). okta-tf-import treats a policy whose apps are all hidden this way as Okta-owned, so the output matches a super admin token run.

## Example output

```hcl
# Engineering
import {
  to = okta_group.engineering
  id = "00g2"
}

# Slack
import {
  to = okta_app_saml.slack
  id = "0oa3"
}
```

Names come from Okta labels (`IT - Admins` becomes `it_admins`) and are de-duplicated per resource type.

## Tested

Against a fresh Okta Integrator Free Plan org with objects created by Terraform: 3 groups, a group rule, OIDC/SAML/bookmark apps, app group assignments, a network zone, a global session policy and an app sign-in policy with custom rules, custom rules on the default sign-on and password policies, a custom authorization server with a scope, a claim, a policy and a rule, OIDC, SAML and Google identity providers with a SAML signing key, 2 users and a group's memberships.

- With every kind included, okta-tf-import wrote 36 import blocks (including the org's default authorization server, its 6 authenticators and the admin user) and skipped every Okta-owned object with a reason.
- `terraform plan -generate-config-out` imported all 36. After the steps under [After generating config](#after-generating-config) and one `terraform apply`, a second `terraform plan` showed no changes.
- Running with a Read-Only Administrator OAuth service app produced the same import blocks as a super admin API token, both with and without DPoP required.

## After generating config

Some values can't be read back from Okta, and some provider defaults aren't set on import. Check these before you apply:

- **Identity provider secrets.** `okta_idp_oidc` and `okta_idp_social` need `client_secret` (or `client_secret_wo`), which the generated config leaves empty. `okta_idp_oidc` fails to plan without it. `okta_idp_social` plans, but Okta rejects the apply ("clientSecret cannot be left blank"), so nothing is changed.
- **`okta_authenticator`.** The first plan sets `legacy_ignore_name`, `provider_hostname` and `provider_user_name_template` to their defaults. For built-in authenticators the provider doesn't send these to Okta, so this only updates state. But the update call itself fails for an inactive Phone authenticator in an org without a telephony provider. Add this to each `okta_authenticator` block until the provider sets the defaults on import:

  ```hcl
  lifecycle {
    ignore_changes = [legacy_ignore_name, provider_hostname, provider_user_name_template]
  }
  ```

- **`okta_app_oauth`.** The first plan sets `omit_secret`, `refresh_token_leeway`, `refresh_token_rotation` and `skip_authentication_policy`. Applying that is harmless, and the plan after it is empty. The provider fix is in review: [okta/terraform-provider-okta#3050](https://github.com/okta/terraform-provider-okta/pull/3050).
- **`okta_idp_saml`, `okta_idp_oidc`, `okta_idp_social`.** The first plan may set `issuer_mode`, `status` or `protocol_type` to the values Okta already has. Applying that is harmless.

## How it works

- Uses only the Python standard library (OAuth needs the optional `cryptography` package).
- Follows Okta's `Link: rel="next"` pagination.
- On HTTP 429 it waits until `X-Rate-Limit-Reset`, then retries.
- With OAuth, it signs a 5-minute client assertion (RS256), caches the access token, and refreshes it a minute before it expires.
- With DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)), it generates an RSA key in memory for the run and signs a proof for the token request and for every API call. The proof for an API call includes a hash of the access token. If Okta asks for a nonce, it retries once with it. A copied access token is useless without that key, and the key is never written to disk.

## Roadmap

- Clean up generated HCL so the first plan is empty

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

Tests run against a fake Okta API (`tests/fake_okta.py`), so no org or token is needed.

## License

MIT
