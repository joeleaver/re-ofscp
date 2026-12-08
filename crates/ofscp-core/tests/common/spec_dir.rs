//! Where the spec checkout is: the sibling `../ofscp` (`OFSCP_SPEC_DIR`
//! overrides). Its own file so a test that reads only the spec text can
//! include it without the schema helpers of `common`.

use std::path::PathBuf;

/// The spec checkout.
pub fn spec_dir() -> PathBuf {
    std::env::var_os("OFSCP_SPEC_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../ofscp"),
        PathBuf::from,
    )
}
