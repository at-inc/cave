//! E1: before sealing anything, the enclave reads its KMS key's policy and refuses unless it is exactly the release
//! template (`enclave/deploy/kms-key-policy.template.json`, a copy of the infra lane's) rendered for this image's
//! PCR0. The parent picks the key ARN, so this check is what makes that choice safe.

use serde_json::Value;

use cave_core::error::{Result, VaultError};

pub const TEMPLATE: &str = include_str!("../../../deploy/kms-key-policy.template.json");

pub const ACCOUNT_ID: &str = "617255150927";
/// The parent instance role and the release deploy role of this image's CAVE (Pulumi `infrastructure/vault.ts`).
/// Staging kept the pre-CAVE names (`aside-vault-*`); production has its own (`aside-vault-production-*`).
#[cfg(feature = "staging")]
pub const PARENT_ROLE_ARN: &str = "arn:aws:iam::617255150927:role/aside-vault/aside-vault-parent";
#[cfg(feature = "staging")]
pub const DEPLOY_ROLE_ARN: &str = "arn:aws:iam::617255150927:role/aside-vault/aside-vault-release-deploy";
#[cfg(not(any(feature = "staging", feature = "production-cloud")))]
pub const PARENT_ROLE_ARN: &str = "arn:aws:iam::617255150927:role/aside-vault/aside-vault-production-parent";
#[cfg(not(any(feature = "staging", feature = "production-cloud")))]
pub const DEPLOY_ROLE_ARN: &str = "arn:aws:iam::617255150927:role/aside-vault/aside-vault-production-release-deploy";
#[cfg(feature = "production-cloud")]
pub const PARENT_ROLE_ARN: &str = "arn:aws:iam::617255150927:role/aside-vault/aside-vault-cloud-parent";
#[cfg(feature = "production-cloud")]
pub const DEPLOY_ROLE_ARN: &str = "arn:aws:iam::617255150927:role/aside-vault/aside-vault-cloud-release-deploy";
pub const DEPLOYER_ARN: &str = "arn:aws:iam::617255150927:user/jun-mbp14-2026";

pub struct Vars<'a> {
    pub account_id: &'a str,
    pub parent_role_arn: &'a str,
    pub deploy_role_arn: &'a str,
    pub deployer_arn: &'a str,
    pub pcr0_hex: &'a str,
}

impl Vars<'_> {
    pub fn production(pcr0_hex: &str) -> Vars<'_> {
        Vars {
            account_id: ACCOUNT_ID,
            parent_role_arn: PARENT_ROLE_ARN,
            deploy_role_arn: DEPLOY_ROLE_ARN,
            deployer_arn: DEPLOYER_ARN,
            pcr0_hex,
        }
    }
}

/// Substitutes `${NAME}` placeholders; an unknown placeholder is an error (as in `release.mjs kms-policy`).
pub fn render(template: &str, vars: &Vars<'_>) -> Result<Value> {
    let mut out = String::with_capacity(template.len() + 128);
    let mut rest = template;
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 2..];
        let end = tail.find('}').ok_or_else(|| VaultError::internal("policy template: unterminated placeholder"))?;
        out.push_str(match &tail[..end] {
            "ACCOUNT_ID" => vars.account_id,
            "PARENT_ROLE_ARN" => vars.parent_role_arn,
            "DEPLOY_ROLE_ARN" => vars.deploy_role_arn,
            "DEPLOYER_ARN" => vars.deployer_arn,
            "PCR0" => vars.pcr0_hex,
            _ => return Err(VaultError::internal("policy template: unknown placeholder")),
        });
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    serde_json::from_str(&out).map_err(|_| VaultError::internal("policy template is not JSON"))
}

/// Canonical form for comparison: object keys sorted, every array sorted by its elements' canonical text. IAM
/// policy arrays (Statement, Action, Principal lists) are sets, so order carries no meaning; nothing else is
/// relaxed (a string and a one-element array still differ, and every field must match).
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> =
                keys.iter().map(|k| format!("{}:{}", Value::String((*k).clone()), canonical(&m[*k]))).collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => {
            let mut parts: Vec<String> = a.iter().map(canonical).collect();
            parts.sort();
            format!("[{}]", parts.join(","))
        }
        other => other.to_string(),
    }
}

/// `Ok` only if `actual` (the `Policy` string from `kms:GetKeyPolicy`) equals the rendered template.
pub fn check(actual: &str, vars: &Vars<'_>) -> Result<()> {
    let want = render(TEMPLATE, vars)?;
    let got: Value = serde_json::from_str(actual).map_err(|_| VaultError::forbidden("KMS key policy is not JSON"))?;
    if canonical(&got) == canonical(&want) {
        Ok(())
    } else {
        Err(VaultError::forbidden("KMS key policy differs from the release template; refusing to seal"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PCR0: &str = "aa0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001";

    fn rendered() -> Value {
        render(TEMPLATE, &Vars::production(PCR0)).unwrap()
    }

    #[test]
    fn rendered_template_passes_in_any_order() {
        let v = rendered();
        check(&v.to_string(), &Vars::production(PCR0)).unwrap();
        // Statements reordered, keys reordered, pretty-printed.
        let mut r = v.clone();
        r["Statement"].as_array_mut().unwrap().reverse();
        check(&serde_json::to_string_pretty(&r).unwrap(), &Vars::production(PCR0)).unwrap();
        assert!(v.to_string().contains(PCR0) && !v.to_string().contains("${"));
    }

    /// Regression: the CAVE rename once turned this into `aside-cave-parent`, so every release key's policy (rendered
    /// by deploy.sh with the real role) looked tampered with and staging-5 refused to boot.
    #[test]
    fn principals_are_the_live_iam_names() {
        #[cfg(feature = "staging")]
        assert_eq!(PARENT_ROLE_ARN, "arn:aws:iam::617255150927:role/aside-vault/aside-vault-parent");
        #[cfg(feature = "staging")]
        assert_eq!(DEPLOY_ROLE_ARN, "arn:aws:iam::617255150927:role/aside-vault/aside-vault-release-deploy");
        #[cfg(not(any(feature = "staging", feature = "production-cloud")))]
        assert_eq!(PARENT_ROLE_ARN, "arn:aws:iam::617255150927:role/aside-vault/aside-vault-production-parent");
        #[cfg(not(any(feature = "staging", feature = "production-cloud")))]
        assert_eq!(DEPLOY_ROLE_ARN, "arn:aws:iam::617255150927:role/aside-vault/aside-vault-production-release-deploy");
        #[cfg(feature = "production-cloud")]
        assert_eq!(PARENT_ROLE_ARN, "arn:aws:iam::617255150927:role/aside-vault/aside-vault-cloud-parent");
        #[cfg(feature = "production-cloud")]
        assert_eq!(DEPLOY_ROLE_ARN, "arn:aws:iam::617255150927:role/aside-vault/aside-vault-cloud-release-deploy");
        assert_eq!(DEPLOYER_ARN, "arn:aws:iam::617255150927:user/jun-mbp14-2026");
    }

    #[test]
    fn any_change_fails() {
        let other_pcr = PCR0.replace("aa", "bb");
        check(&rendered().to_string(), &Vars::production(&other_pcr)).unwrap_err();

        let mut extra = rendered();
        extra["Statement"].as_array_mut().unwrap().push(serde_json::json!({
            "Sid": "Admin", "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*", "Resource": "*"
        }));
        check(&extra.to_string(), &Vars::production(PCR0)).unwrap_err();

        let mut cond = rendered();
        cond["Statement"][0]["Condition"] = serde_json::json!({});
        check(&cond.to_string(), &Vars::production(PCR0)).unwrap_err();

        let mut principal = rendered();
        principal["Statement"][0]["Principal"]["AWS"] = "arn:aws:iam::617255150927:root".into();
        check(&principal.to_string(), &Vars::production(PCR0)).unwrap_err();

        check("not json", &Vars::production(PCR0)).unwrap_err();
    }

    #[test]
    fn unknown_placeholder_fails() {
        assert!(render(r#"{"a":"${NOPE}"}"#, &Vars::production(PCR0)).is_err());
    }
}
