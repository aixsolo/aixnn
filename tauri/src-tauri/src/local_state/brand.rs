//! Product identity constants used by local state migration only.

/// The independent aixnn installation identity. Legacy AixLink data is read
/// only from the explicitly named legacy installation identity.
pub(crate) struct BrandIdentity;

impl BrandIdentity {
    pub(crate) const PRODUCT_NAME: &'static str = "aixnn";
    pub(crate) const BUNDLE_IDENTIFIER: &'static str = "com.aixnew.aixnn";
    pub(crate) const LEGACY_PRODUCT_NAME: &'static str = "AixLink";
    pub(crate) const LEGACY_BUNDLE_IDENTIFIER: &'static str = "io.aixlink.desktop";
}

#[cfg(test)]
mod tests {
    use super::BrandIdentity;

    #[test]
    fn aixnn_identity_is_distinct_from_the_legacy_installation() {
        assert_eq!(BrandIdentity::PRODUCT_NAME, "aixnn");
        assert_eq!(BrandIdentity::BUNDLE_IDENTIFIER, "com.aixnew.aixnn");
        assert_ne!(
            BrandIdentity::BUNDLE_IDENTIFIER,
            BrandIdentity::LEGACY_BUNDLE_IDENTIFIER
        );
        assert_eq!(BrandIdentity::LEGACY_PRODUCT_NAME, "AixLink");
    }
}
