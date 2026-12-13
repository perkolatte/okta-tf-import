# okta-tf-import

Generate Terraform `import` blocks for the objects already in your Okta org, so you can bring an existing org under the [okta/okta](https://registry.terraform.io/providers/okta/okta/latest) provider without looking up every ID by hand.

> **Status: early (v0.7).** Tested end to end against a real Okta org (see [Tested](#tested)), and run weekly against it by the [live test](.github/workflows/live-test.yml). Review the output before applying.

## Why

Terraform 1.5+ can generate configuration for existing resources, but it needs an `import` block with the right ID for every object. Okta has no discovery feature for this, so teams either copy IDs out of the Admin Console one by one or never move their org to code. `okta-tf-import` reads the org through the Okta API and writes those blocks for you.

## What it imports

| Kind | Terraform resources |
|---|---|
| `groups` | `okta_group` (Okta-mastered groups only) |
| `group_rules` | `okta_group_rule` |
| `group_owners` | `okta_group_owner` (needs Okta Identity Governance; skipped in orgs without it) |
| `apps` | `okta_app_oauth`, `okta_app_saml`, `okta_app_swa`, `okta_app_three_field`, `okta_app_auto_login`, `okta_app_bookmark`, `okta_app_basic_auth` |
| `app_group_assignments` | `okta_app_group_assignments` (apps with at least one group) |
| `app_api_scopes` | `okta_app_oauth_api_scope` (Okta API scopes granted to OIDC and service apps) |
| `policies` | `okta_policy_signon`, `okta_policy_password`, `okta_policy_mfa`, `okta_app_signon_policy`, `okta_policy_profile_enrollment`, `okta_policy_profile_enrollment_apps` |
| `policy_rules` | `okta_policy_rule_signon`, `okta_policy_rule_password`, `okta_policy_rule_mfa`, `okta_app_signon_policy_rule`, `okta_policy_rule_profile_enrollment`, `okta_policy_rule_idp_discovery` (custom rules, including ones added to Okta's default policies) |
| `network_zones` | `okta_network_zone` |
| `auth_servers` | `okta_auth_server`, `okta_auth_server_default` |
| `auth_server_scopes` | `okta_auth_server_scope` (custom scopes) |
| `auth_server_claims` | `okta_auth_server_claim` (custom claims) |
| `auth_server_policies` | `okta_auth_server_policy`, `okta_auth_server_policy_rule` |
| `authenticators` | `okta_authenticator` |
| `identity_providers` | `okta_idp_oidc`, `okta_idp_saml`, `okta_idp_social`, `okta_idp_saml_key` |
| `device_assurance` | `okta_policy_device_assurance_macos`, `_windows`, `_ios`, `_android`, `_chromeos` |
| `admin_roles` | `okta_group_role`, `okta_user_admin_roles`, `okta_app_oauth_role_assignment`, `okta_admin_role_custom`, `okta_resource_set`, `okta_admin_role_custom_assignments` |
| `schema_properties` | `okta_user_schema_property`, `okta_group_schema_property`, `okta_app_user_schema_property` (custom attributes) |
| `profile_mappings` | `okta_profile_mapping` |
| `user_types` | `okta_user_type` (all but the default type) |
| `linked_objects` | `okta_link_definition` |
| `trusted_origins` | `okta_trusted_origin` |
| `hooks` | `okta_event_hook`, `okta_inline_hook` |
| `log_streams` | `okta_log_stream` |
| `behaviors` | `okta_behavior_anomalous_location`, `_anomalous_device`, `_anomalous_ip`, `okta_behavior_velocity`, `okta_behavior` (see below) |
| `brands` | `okta_brand`, `okta_theme`, `okta_email_customization`, `okta_domain` (custom domains), `okta_email_domain` |
| `sms_templates` | `okta_template_sms` (custom templates) |
| `email_servers` | `okta_email_smtp_server` |
| `captchas` | `okta_captcha`, `okta_captcha_org_wide_settings` |
| `org_settings` | `okta_org_configuration`, `okta_threat_insight_settings`, `okta_rate_limiting` |
| `access_certifications` (only with `--include`) | `okta_campaign` (scheduled and recurring campaigns; finished ones are skipped) |
| `collections` (only with `--include`) | `okta_collection` |
| `entitlements` (only with `--include`) | `okta_entitlement` (per app), `okta_entitlement_bundle` |
| `access_requests` (only with `--include`) | `okta_request_setting_organization`, and for each app with request conditions: `okta_request_setting_resource`, `okta_request_conditions`, `okta_request_sequence` |
| `users` (only with `--include`) | `okta_user` |
| `group_memberships` (only with `--include`) | `okta_group_memberships` (all current members, `track_all_users`) |
| `app_users` (only with `--include`) | `okta_app_user` (users assigned to an app directly, not through a group) |

The four Identity Governance (OIG) kinds read the `/governance/api` endpoints and are only read when named in `--include`, e.g. `--include access_certifications,collections,entitlements,access_requests` alongside the kinds you want. In an org without OIG they print "not available in this org" and the rest of the run carries on. With an OAuth service app, grant the matching `okta.governance.*.read` scopes first: they're requested only when these kinds are included, because Okta rejects a token request for scopes the app wasn't granted.

`users`, `group_memberships` and `app_users` are left out unless you name them in `--include`: large orgs have thousands of users, and many teams keep people out of Terraform on purpose. Groups filled by a group rule are skipped for `group_memberships`, so Terraform and the rule don't fight over the member list.

Skipped, with the reason printed: Okta's built-in apps (Admin Console, Dashboard, Workflows, ...) with their sign-in policies and profile mappings, the Everyone and Okta Administrators groups, groups pushed from AD/HR systems, system default policies, rules, zones, scopes and claims, the custom role and resource set Okta creates for Workflows, apps whose sign-on mode has no provider resource, identity providers with no provider resource (smart card, identity verification vendors), the org's own okta.com domain, Okta's default SMS template, and behavior types with no provider resource (New ASN).

Admin roles that come from a custom role are imported once, as `okta_admin_role_custom_assignments`, not again on each group. A user's roles that come through a group belong to that group's `okta_group_role`, so `okta_user_admin_roles` only covers roles assigned to the user directly. The one rule of a sign-up policy is imported even though Okta marks it `system`, because it holds all of the policy's settings.

Okta creates a set of behavior detection rules (New City, New Device, Velocity, ...) in every org. They're imported because admins can change or delete them. A location behavior with a radius (New Geo-Location) is imported as the deprecated `okta_behavior`, because provider 8.0's `okta_behavior_anomalous_location` fails to read Okta's decimal radius (fix: [okta/okta-sdk-golang#620](https://github.com/okta/okta-sdk-golang/pull/620)). Security notification emails aren't imported: the provider reads them through an internal Okta API that only works with an API token.

The generated config needs okta/okta provider 8.0 or later.

## Quick start

```sh
pip install okta-tf-import

export OKTA_API_TOKEN=...           # a read-only admin token is enough
okta-tf-import --org-url https://your-org.okta.com --provider-file provider.tf

terraform init
terraform plan -generate-config-out=generated.tf

# Fix what Terraform can't generate on its own (see below), one file per kind
okta-tf-import --org-url https://your-org.okta.com --fix-generated generated.tf --split
```

Review the generated files, keep what you want, then `terraform apply` to record the imports in state. Nothing in Okta changes during import.

Options:

```
--out FILE             where to write import blocks (default imports.tf)
--provider-file FILE   also write a provider block for the org
--include KINDS        only these kinds, comma-separated (see --list-kinds);
                       users, group_memberships, app_users and the OIG kinds are only read when named here
--exclude KINDS        skip these kinds
--name GLOB            only objects whose label matches, e.g. 'dept-*' (repeatable)
--exclude-name GLOB    skip objects whose label matches (repeatable)
--id GLOB              only objects whose Okta ID (or part of a nested ID) matches (repeatable)
--state FILE           leave out objects this Terraform state already manages
--check                with --state: list what Terraform doesn't manage, write nothing
--json                 with --check: print the report as JSON
--fix-generated FILE   clean up config from terraform plan -generate-config-out
--split                with --fix-generated: one generated_<kind>.tf per kind
--coverage SCHEMA      compare with `terraform providers schema -json` output (- for stdin)
--token-env NAME       environment variable with the token (default OKTA_API_TOKEN)
```

The token is only read from the environment, never from a flag, so it doesn't end up in your shell history.

### Pick objects by name

`--name` and `--exclude-name` filter on the label written above each import block (the group name, app label, policy name, and so on). Patterns are shell-style globs (`*`, `?`, `[abc]`), case-insensitive, and both flags can be given more than once:

```sh
# Only the department groups and their rules, but not the test ones
okta-tf-import --org-url https://your-org.okta.com --include groups,group_rules \
  --name 'dept-*' --exclude-name '*test*'
```

`--id` does the same with Okta IDs. A nested import ID such as `policy_id/rule_id` matches if the whole ID or either part matches, so `--id 00p1abc` picks a policy's rules as well as the policy. Use it when two objects share a name.

Nested objects carry their parent in the label (`Default Policy - Allow IT`, `Engineering - Ada Lovelace`), so `--name 'Default Policy*'` picks a policy and its rules together. With `--check`, the same filters limit what's reported.

### Orgs already partly in Terraform

If some of the org is already managed, pass the existing state so those objects aren't imported twice:

```sh
terraform state pull > current-state.json      # works with any backend
okta-tf-import --org-url https://your-org.okta.com --state current-state.json
```

`terraform show -json` output works too, including resources in modules. Nested objects (policy rules, schema properties, role assignments, ...) are matched on their parent IDs as well, so a rule with the same ID under a different policy isn't mistaken for a managed one.

### Find objects created outside Terraform

Once the org is in Terraform, `--check` reports anything created in the Admin Console since:

```sh
terraform state pull > state.json
okta-tf-import --org-url https://your-org.okta.com --state state.json --check
```

It prints each unmanaged object and exits with status 3, or 0 if there's nothing to report (1 means an error, 2 a usage mistake). Run it on a schedule in CI to catch changes made outside code review. Use the same `--include` and `--exclude` as your imports so kinds you leave out on purpose aren't reported.

Add `--json` to get the report as a JSON document on stdout, for posting to Slack or opening a ticket. It's printed even when nothing is unmanaged, and the exit status is the same:

```json
{
  "state": "state.json",
  "unmanaged": 1,
  "objects": [
    {"type": "okta_network_zone", "id": "nzo2", "label": "Office IPs", "kind": "network_zones"}
  ]
}
```

[`examples/drift-check.yml`](examples/drift-check.yml) is a ready-made GitHub Actions workflow that does this every weekday with a read-only OAuth service app. It fails the run when it finds something, so GitHub emails you, and lists the objects in the run summary. Copy it to `.github/workflows/`, then set the `OKTA_ORG_URL` and `OKTA_CLIENT_ID` variables, the `OKTA_PRIVATE_KEY` secret, and your backend's credentials.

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
3. Grant the Okta API scopes for the kinds you import. For everything:
   `okta.groups.read`, `okta.apps.read`, `okta.appGrants.read`, `okta.policies.read`, `okta.networkZones.read`, `okta.authorizationServers.read`, `okta.authenticators.read`, `okta.idps.read`, `okta.deviceAssurance.read`, `okta.roles.read`, `okta.users.read`, `okta.schemas.read`, `okta.userTypes.read`, `okta.profileMappings.read`, `okta.linkedObjects.read`, `okta.trustedOrigins.read`, `okta.eventHooks.read`, `okta.inlineHooks.read`, `okta.logStreams.read`, `okta.behaviors.read`, `okta.brands.read`, `okta.templates.read`, `okta.domains.read`, `okta.emailDomains.read`, `okta.emailServers.read`, `okta.captchas.read`, `okta.orgs.read`, `okta.threatInsights.read`, `okta.rateLimits.read`.
   okta-tf-import only asks for the scopes of the kinds it reads. Okta leaves out scopes the app wasn't granted, so a kind whose scope is missing gets HTTP 403 and is skipped with the reason printed.
4. Assign the app the **Read-Only Administrator** role.

A read-only admin can't see Okta's built-in apps (Okta returns 403). okta-tf-import treats a policy whose apps are all hidden this way as Okta-owned, so the output matches a super admin token run.

A Read-Only Administrator also can't read admin role assignments, the user and group profile schemas, the API scopes granted to apps, linked objects, log streams or rate limit settings. When Okta refuses (HTTP 403), okta-tf-import leaves those out and prints why. It doesn't stop the run. In testing, reading admin roles took a Super Administrator. The user and group schemas needed an Org Administrator. A custom admin role with `okta.iam.read` wasn't enough for either.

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

Against a fresh Okta Integrator Free Plan org with objects created by Terraform:
- **Directory:** groups, a group rule, OIDC/SAML/bookmark apps and app group assignments, 2 users and a group's memberships.
- **Policies:** a network zone, a global session policy and an app sign-in policy with custom rules, and custom rules on the default sign-on and password policies.
- **Authorization server:** a custom server with a scope, a claim, a policy and a rule.
- **Identity providers:** OIDC, SAML and Google identity providers, a SAML signing key, and an IdP routing rule.
- **Sign-up and devices:** a sign-up policy with an app, and a macOS device assurance policy.
- **Admin roles:** a group with a standard admin role, and a custom role with a resource set assigned to a group.
- **Custom attributes:** a user attribute, a group attribute and an app user attribute.
- **Org settings:** a user type, a linked object, a trusted origin, an event hook, an inline hook, a velocity behavior, a user assigned to an app directly, and the org's brand, theme and settings.

Group owners, log streams, custom SMS templates, CAPTCHAs, custom domains, email domains, email customizations and SMTP servers are covered by unit tests only: an Integrator org can't create most of them. Group owners need Okta Identity Governance. In an org without it, Okta refuses with error E0000015 and okta-tf-import skips the kind.

Results:

- With every kind included (except `users`), okta-tf-import wrote 102 import blocks and skipped every Okta-owned object with a reason. The 102 include the default authorization server, the 6 authenticators, the super admin's roles, the service app's role, the profile mappings Okta creates for each app and IdP, and Okta's default behaviors.
- `terraform plan -generate-config-out` imported all 102. After `--fix-generated --split`, with no hand edits, one `terraform apply` imported them all, and a second `terraform plan` showed no changes.
- `--check` against the test objects' own state listed the 56 objects that state doesn't manage and exited 3. Against the state after import it reported nothing and exited 0.
- Run again with `--state` pointing at that state, it wrote 0 import blocks. Pointed at the state of the Terraform that created the test objects, it left out exactly those objects.
- A Read-Only Administrator OAuth service app, with and without DPoP, produced the same import blocks as a super admin API token, minus the kinds Okta doesn't let that role read (see above), which it reports as skipped.

## After generating config

Some values can't be read back from Okta, and some provider defaults aren't set on import. `--fix-generated` handles three of them, in place or, with `--split`, while writing one file per kind:

- **Identity provider secrets.** Okta never returns the `client_secret` of an `okta_idp_oidc` or `okta_idp_social`. `okta_idp_oidc` fails to plan without it, and Okta rejects an `okta_idp_social` apply with it blank. `--fix-generated` points it at a sensitive variable, like `var.idp_oidc_partner_client_secret`, and adds the `variable` block. Set it with `TF_VAR_idp_oidc_partner_client_secret`.
- **`okta_authenticator`.** The provider doesn't set `legacy_ignore_name`, `provider_hostname` and `provider_user_name_template` on import. The first plan would set them, and that update fails for an inactive Phone authenticator in an org without a telephony provider. `--fix-generated` adds a `lifecycle { ignore_changes = [...] }` for them.
- **`okta_resource_set`.** The provider doesn't read `resources` on import, so the generated config has none and fails to plan. `--fix-generated` looks them up in Okta and fills them in, as API URLs, or as ORNs if some resource has no URL. The provider fix is in review: [okta/terraform-provider-okta#3057](https://github.com/okta/terraform-provider-okta/pull/3057).

`--fix-generated` only changes what's still unfixed, so running it twice is safe. With `--split` it won't overwrite existing `generated_*.tf` files, and it removes the original file so Terraform doesn't see every resource twice.

The first plan after that still shows a few in-place updates. Applying them is harmless and the next plan is empty:

- **`okta_app_oauth`** sets `omit_secret`, `refresh_token_leeway`, `refresh_token_rotation` and `skip_authentication_policy`. The provider fix is in review: [okta/terraform-provider-okta#3050](https://github.com/okta/terraform-provider-okta/pull/3050).
- **`okta_resource_set`** records the resources in state. Okta already has them, so nothing changes there.
- **`okta_idp_saml`, `okta_idp_oidc`, `okta_idp_social`, `okta_app_user_schema_property`, `okta_policy_rule_profile_enrollment`** may set values like `issuer_mode`, `status`, `protocol_type`, `permissions` or `user_type` to what Okta already has.

`--fix-generated` leaves these alone on purpose. The provider doesn't record these attributes on import, so Terraform fills in its defaults. The only way to hide them would be `ignore_changes`, which would also hide real changes to things like `status` later. The two `client_secret` updates are real: they write the secret from your variable to Okta.

### What it doesn't import

To see which of the provider's resource types okta-tf-import covers, for the provider version you have installed:

```sh
terraform providers schema -json | okta-tf-import --coverage -
```

It lists the types it imports with deprecated types, the types whose objects it imports under another type (for example `okta_app_group_assignment` as `okta_app_group_assignments`), and every type it doesn't import. With provider 8.0.0 it imports 77 of 172. Most of the rest are Okta Identity Governance, settings Okta manages, or things you can't read back, like API tokens.

## How it works

- Uses only the Python standard library (OAuth needs the optional `cryptography` package).
- Follows Okta's `Link: rel="next"` pagination.
- On HTTP 429 it waits until `X-Rate-Limit-Reset`, then retries. Dropped connections and timeouts are retried with backoff.
- With OAuth, it signs a 5-minute client assertion (RS256), caches the access token, and refreshes it a minute before it expires.
- With DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)), it generates an RSA key in memory for the run and signs a proof for the token request and for every API call. The proof for an API call includes a hash of the access token. If Okta asks for a nonce, it retries once with it. A copied access token is useless without that key, and the key is never written to disk.

## Roadmap

- Import "New ASN" behaviors once `okta_behavior_new_asn` is in a provider release
- Import location behaviors with a radius as `okta_behavior_anomalous_location` instead of the deprecated `okta_behavior`, once the SDK fix reaches a provider release
- Move org-wide CAPTCHA settings from the deprecated `okta_captcha_org_wide_settings` to `okta_org_captcha` once its Read sets `enabled_pages`. In provider 8.0.0 it only reads `captcha_id`, so imported config would drop the pages CAPTCHA is on.
- Cover the rest of the provider's resource types: see [docs/COVERAGE_PLAN.md](docs/COVERAGE_PLAN.md)

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

Tests run against a fake Okta API (`tests/fake_okta.py`), so no org or token is needed.

## License

MIT
