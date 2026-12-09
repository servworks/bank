/// The distributor of this Bank client.
///
/// Common values include `nixpkgs`, `bank` and `dev`.
pub const BANK_DISTRIBUTOR: &str = if let Some(distro) = option_env!("BANK_DISTRIBUTOR") {
    distro
} else {
    "unknown"
};
