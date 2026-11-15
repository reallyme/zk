// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fmt;

use serde::de::{DeserializeSeed, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::{
    shape::{next_collection_depth, CountBudget},
    WitnessError, INVALID_ARTIFACT,
};

#[derive(Clone, Copy)]
pub(super) struct Limits {
    entries: u32,
    values: u32,
}

// The pinned outer objects use up to 76 entries and 978 values. The debug
// objects use up to 102,440 entries and 105,223 values, mostly locations.
pub(super) const ARTIFACT_LIMITS: Limits = Limits {
    entries: 1024,
    values: 16 * 1024,
};
pub(super) const DEBUG_LIMITS: Limits = Limits {
    entries: 256 * 1024,
    values: 512 * 1024,
};

pub(super) fn check<'de, R: serde_json::de::Read<'de>>(
    mut deserializer: serde_json::Deserializer<R>,
    limits: Limits,
) -> Result<(), WitnessError> {
    let mut admission = Admission {
        values: CountBudget::new(limits.values),
        failure: None,
    };
    let root = JsonValue {
        admission: &mut admission,
        entry_limit: limits.entries,
        parent_depth: 0,
    };
    root.deserialize(&mut deserializer)
        .and_then(|()| deserializer.end())
        .map_err(|_| admission.failure.unwrap_or(INVALID_ARTIFACT))
}

struct Admission {
    values: CountBudget,
    failure: Option<WitnessError>,
}

impl Admission {
    fn check<T, E: Error>(&mut self, result: Result<T, WitnessError>) -> Result<T, E> {
        result.map_err(|error| {
            // Serde owns the parsing error. Retain the typed reason at
            // this boundary so resource rejection needs no text matching.
            self.failure = Some(error);
            E::custom(error)
        })
    }
}

struct JsonValue<'a> {
    admission: &'a mut Admission,
    entry_limit: u32,
    parent_depth: u32,
}

impl<'de> DeserializeSeed<'de> for JsonValue<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        let charge = self.admission.values.charge(1);
        self.admission.check(charge)?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonValue<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value within the artifact limits")
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E: Error>(self, _value: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: Error>(self, _value: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: Error>(self, _value: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: Error>(self, _value: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: Error>(self, _value: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
        let depth = self
            .admission
            .check(next_collection_depth(self.parent_depth))?;
        let mut entries = CountBudget::new(self.entry_limit);
        while sequence
            .next_element_seed(JsonValue {
                admission: self.admission,
                entry_limit: self.entry_limit,
                parent_depth: depth,
            })?
            .is_some()
        {
            self.admission.check(entries.charge(1))?;
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let depth = self
            .admission
            .check(next_collection_depth(self.parent_depth))?;
        let mut entries = CountBudget::new(self.entry_limit);
        while map.next_key::<IgnoredAny>()?.is_some() {
            self.admission.check(entries.charge(1))?;
            map.next_value_seed(JsonValue {
                admission: self.admission,
                entry_limit: self.entry_limit,
                parent_depth: depth,
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
