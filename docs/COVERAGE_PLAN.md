# Plan: cover all 172 resource types in okta/okta 8.0.0

Run `terraform providers schema -json | okta-tf-import --coverage -` to see where things stand. On 2026-12-12, with provider 8.0.0:

| | Types |
|---|---|
| Imported | 85 |
| Covered under another type (same objects, e.g. `okta_request_condition` via `okta_request_conditions`) | 21 |
| Not covered yet | 66 |
| **Total** | **172** |

Of the 66, 18 types don't support `terraform import` in the provider at all. No tool can import those, so "all 172" means: import everything that can be imported, and add import support upstream where it makes sense. The plan below sorts the 66 into waves. Each wave is a release.

Every new collector follows the same rules as the existing ones:

- **Skip what Okta owns.** System defaults, built-in apps, and anything an admin can't change are reported as skipped, with a reason.
- **Handle missing features.** If the org lacks the feature, raise `OktaFeatureUnavailable` so the run carries on.
- **Pass the existing checks.** Add a fake-Okta fixture and a test, add the type to `KIND_TYPES` and `KIND_SCOPES`, and confirm `test_every_type_maps_to_its_kind` passes.
- **Test it live.** Run the weekly live test on the Integrator org, check that `-generate-config-out` output validates, and check that the first plan after import is empty, or record why it isn't.

## Wave 1: org configuration (22 types, v0.9)

These are plain lists or singletons that admins configure. They're imported by default.

| Type | Import ID | Source / notes |
|---|---|---|
| `okta_policy_mfa_default` | `.` | The default MFA enrollment policy, skipped today as `system`. Import its settings with this type. |
| `okta_policy_password_default` | `.` | Same, for the default password policy. |
| `okta_auth_server_claim_default` | `<auth_server_id>/<claim_name>` | The system claims (`sub`, `address`, ...) skipped today. Import them only where they differ from Okta's defaults, otherwise it's noise. |
| `okta_user_base_schema_property` | `<property>` or `<user_type_id>.<property>` | The base user attributes (`login`, `email`, ...). Many orgs change their permissions or required flag. |
| `okta_app_user_base_schema_property` | `<app_id>/<property>` | Same, per app. |
| `okta_rate_limit_admin_notification_settings` | `.` | Add to `ORG_SINGLETONS`. |
| `okta_rate_limit_warning_threshold_percentage` | `.` | Add to `ORG_SINGLETONS`. |
| `okta_realm` | `<realm_id>` | `/api/v1/realms`; needs the Realms feature. |
| `okta_realm_assignment` | `<realm_assignment_id>` | `/api/v1/realm-assignments`. |
| `okta_ui_schema` | `<ui_schema_id>` | `/api/v1/meta/uischemas` (sign-up form layouts). |
| `okta_push_provider` | `<push_provider_id>` | `/api/v1/push-providers` (APNs/FCM for custom authenticators). |
| `okta_security_events_provider` | `<provider_id>` | `/api/v1/security-events-providers` (SSF/shared signals). |
| `okta_hook_key` | `<hook_key_id>` | `/api/v1/hook-keys` (signing keys for inline hooks). |
| `okta_api_service_integration` | `<integration_id>` | `/integrations/api/v1/api-services`. |
| `okta_entity_risk_policy_rule` | `<policy_id>/<rule_id>` | Rules of the `ENTITY_RISK` policy. The policy itself is one per org and has no resource, like IdP discovery. |
| `okta_post_auth_session_policy_rule` | `<policy_id>/<rule_id>` | Rules of the `POST_AUTH_SESSION` policy. |
| `okta_session_violation_policy_rule` | `<policy_id>/<rule_id>` | Find its policy type and import ID format in the provider source first. The docs page has no import section. |
| `okta_customized_signin_page` | `<brand_id>` | Only for brands whose sign-in page was customized (`/api/v1/brands/{id}/pages/sign-in/customized` returns 200). |
| `okta_email_template_settings` | `<brand_id>/<template_name>` | Only for templates whose recipients setting isn't the default. |
| `okta_authenticator_method_webauthn` | `<authenticator_id>` | The method settings of the WebAuthn authenticator. |
| `okta_authenticator_webauthn_custom_aaguid` | `<authenticator_id>/<aaguid>` | Allowed security key models. |
| `okta_authenticator_tac` | `<authenticator_id>` | Temporary access code authenticator, where enabled. |

## Wave 2: app and admin details (12 types, v0.10)

These need a call per app, group or role. Most are imported by default. Where a type changes how existing app imports behave, it gets its own kind, so users can leave it out.

| Type | Import ID | Notes |
|---|---|---|
| `okta_app_connection` | `<app_id>` | Provisioning connection, for apps with provisioning on. The token or secret can't be read back, so mark it in the generated config like IdP secrets. |
| `okta_app_features` | `<app_id>/<feature>` | `USER_PROVISIONING`, `INBOUND_PROVISIONING`, from `/api/v1/apps/{id}/features`. |
| `okta_push_group` | `<app_id>/<mapping_id>` | Group push mappings. |
| `okta_app_federated_claim` | `<app_id>/<claim_id>` | Federated claims on OIDC/SAML apps. |
| `okta_app_saml_app_settings` | `<app_id>` | The `settings.app` block of catalog SAML apps. Only where it isn't empty. |
| `okta_app_shared_credentials` | `<app_id>` | Some SWA apps use shared credentials. Decide whether to import them with this type instead of `okta_app_swa`, after checking which one gives an empty first plan. |
| `okta_app_secure_password_store` | `<app_id>` | Same decision for the secure password store variant. |
| `okta_admin_role_targets` | `<user_id>/<role_type>` | Group and app targets of a user's admin role. `okta_user_admin_roles` doesn't carry them. |
| `okta_role_subscription` | `<role_ref>/<notification_type>` | Admin email notification subscriptions per role. |
| `okta_agent_pool_update` | `<pool_id>/<update_id>` | Scheduled AD/LDAP agent auto-updates. |
| `okta_feature` | `<feature_id>` | Self-service early-access features. Only features an admin can toggle, and opt-in, because the list changes with Okta releases. |
| `okta_org_captcha` | `_` | Blocked: in 8.0.0 its Read sets only `captcha_id`, not `enabled_pages`. Fix that upstream, then switch from the deprecated `okta_captcha_org_wide_settings`. |

## Wave 3: people and devices, opt-in only (7 types)

These are left out unless named in `--include`, like `users`, because they're data about people and devices, not configuration.

| Type | Import ID | Notes |
|---|---|---|
| `okta_device` | `<device_id>` | Device inventory. Large orgs have thousands. |
| `okta_link_value` | `<primary_name>/<primary_user_id>` | Manager/assistant style links between users. |
| `okta_user_subscription` | `<user_id>/<notification_type>` | Per-admin notification subscriptions. |
| `okta_user_risk` | `<user_id>` | Users with a risk level set by an admin. Usually temporary, so useful only for drift checks. |
| `okta_identity_source_user` | `<source_id>/<external_id>` | Users from a custom identity source. |
| `okta_identity_source_group` | `<source_id>/<group_id>` | Groups from a custom identity source. |
| `okta_identity_source_group_membership` | `<source_id>/<group_ext_id>/<member_ext_id>` | Memberships from a custom identity source. |

## Won't import, by design (7 types)

Each of these supports import in the provider, but importing it would be wrong. Each one gets a line in the README so the gap is visible.

| Type | Why |
|---|---|
| `okta_security_notification_emails` | The provider reads it through an internal API that only works with an API token, not OAuth. It's already documented in the README. Revisit if the provider moves to a public API. |
| `okta_user_factor_question` | It holds a user's security question and answer: a secret about a person. |
| `okta_app_token` | OAuth refresh tokens issued to users: runtime grants, not configuration. |
| `okta_request_v2` | A single access request: a workflow record, not configuration. |
| `okta_end_user_my_requests` | Same, from the requester's side. |
| `okta_review` | A single access review item inside a campaign. The campaign (`okta_campaign`) is the configuration. |
| `okta_email_sender` (deprecated) | Replaced by `okta_email_domain`, which is imported. |

## No import support in provider 8.0.0 (18 types)

| Type | What it is | Path |
|---|---|---|
| `okta_api_token` | Creates an API token; the secret exists only at creation | Never importable |
| `okta_domain_certificate` | Uploads a TLS certificate for a custom domain | Never importable (the private key can't be read back) |
| `okta_domain_verification` | Triggers DNS verification of a domain | An action, not an object |
| `okta_email_domain_verification` | Triggers verification of an email domain | An action, not an object |
| `okta_email_sender_verification` (deprecated) | Triggers verification of an email sender | An action, not an object |
| `okta_event_hook_verification` | Triggers verification of an event hook | An action, not an object |
| `okta_identity_source_import` | Starts an import session for a custom identity source | An action, not an object |
| `okta_preview_signin_page` | Sets the sign-in page preview | Transient |
| `okta_org_support` | Grants Okta Support temporary access | Transient, and should never be codified |
| `okta_trusted_server` | Trusted authorization servers of an auth server | **Upstream PR**: add an importer (`<auth_server_id>/<trusted_id>`) |
| `okta_label` | OIG resource labels | **Upstream PR**: add an importer |
| `okta_resource_owner` | OIG resource owners | **Upstream PR**: add an importer |
| `okta_collections_assignment` | Who a collection is assigned to | **Upstream PR**: add an importer |
| `okta_collections_resource` | Resources in a collection | **Upstream PR**: add an importer |
| `okta_device_posture_check` | Custom device posture checks | **Upstream PR**: add an importer |
| `okta_principal_rate_limits` | Rate limits per API token or service app | **Upstream PR**: add an importer |
| `okta_factor` | Classic Engine org factors | Classic Engine only; low value. Upstream PR if someone asks |
| `okta_factor_totp` | Classic Engine custom TOTP factor | Same |

The seven upstream PRs fit the same pattern as the provider fixes already submitted (#3040–#3057): add an `ImportState` that parses the ID, and an acceptance test with an `ImportStateVerify` step on the Integrator org. Once each is released, its type moves into a wave above.

## Totals after each step

| Step | Imported | Covered by another type | Not coverable | Left |
|---|---|---|---|---|
| Now (v0.8) | 85 | 21 | 0 counted | 66 |
| Wave 1 | 107 | 21 | | 44 |
| Wave 2 | 118 | 21 | | 33 (incl. `okta_org_captcha` until fixed upstream) |
| Wave 3 | 125 | 21 | | 26 |
| Documented as won't import or no import | 125 | 21 | 26 (18 no import, 7 by design, `okta_org_captcha`) | 0 unexplained |
| Seven upstream importers released | up to 132 | 21 | 19 | 0 unexplained |

Every type then shows up in one of four places in `--coverage`: imported, covered by another type, won't import (with the reason), or not importable in this provider version. A planned follow-up is to have `--coverage` print those last two groups from a table in `coverage.py`, so the report explains every type it doesn't import.
