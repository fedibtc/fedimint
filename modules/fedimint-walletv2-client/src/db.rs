use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::{impl_db_lookup, impl_db_record};
use serde::Serialize;
use strum_macros::EnumIter;

#[repr(u8)]
#[derive(Clone, Debug, EnumIter)]
pub enum DbKeyPrefix {
    NextOutputIndex = 0x31,
    ValidAddressIndex = 0x32,
    /// Taken from the range `0xb0..=0xcf`, which is set aside for external
    /// use, so that it can't clash with a prefix added upstream
    AddressSearchProgress = 0xb0,
}

impl std::fmt::Display for DbKeyPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct NextOutputIndexKey;

impl_db_record!(
    key = NextOutputIndexKey,
    value = u64,
    db_prefix = DbKeyPrefix::NextOutputIndex
);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ValidAddressIndexKey(pub u64);

impl_db_record!(
    key = ValidAddressIndexKey,
    value = (),
    db_prefix = DbKeyPrefix::ValidAddressIndex
);

#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct ValidAddressIndexPrefix;

impl_db_lookup!(
    key = ValidAddressIndexKey,
    query_prefix = ValidAddressIndexPrefix
);

/// How far the search for the next valid address index has got. It only exists
/// while a search is under way.
#[derive(Clone, Debug, Encodable, Decodable, Serialize)]
pub struct AddressSearchProgressKey;

/// Every index from `start_index` up to but not including `next_index` was
/// tried and is not valid.
#[derive(Clone, Debug, PartialEq, Eq, Encodable, Decodable, Serialize)]
pub struct AddressSearchProgress {
    pub start_index: u64,
    pub next_index: u64,
}

impl_db_record!(
    key = AddressSearchProgressKey,
    value = AddressSearchProgress,
    db_prefix = DbKeyPrefix::AddressSearchProgress
);
