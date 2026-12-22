// The Python protocols require JSON strings. Serde's default enum decoder also
// accepts externally tagged objects such as {"approved": null}; reject those
// at the type boundary rather than letting each transport remember to do it.
macro_rules! string_enum {
    ($(#[$docs:meta])* $visibility:vis enum $name:ident ($field:literal) {
        $($(#[$variant_docs:meta])* $variant:ident => $value:literal),+ $(,)?
    }) => {
        $(#[$docs])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        #[serde(try_from = "String", into = "String")]
        $visibility enum $name {
            $(
                $(#[$variant_docs])*
                $variant,
            )+
        }

        impl $name {
            /// Return the exact protocol spelling accepted by string decoding.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }
        }

        impl TryFrom<String> for $name {
            type Error = crate::Error;

            fn try_from(value: String) -> crate::Result<Self> {
                match value.as_str() {
                    $($value => Ok(Self::$variant)),+,
                    _ => Err(crate::Error::InvalidField {
                        field: $field,
                        expected: concat!("a supported ", $field, " string"),
                    }),
                }
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.as_str().to_owned()
            }
        }
    };
}

pub(crate) use string_enum;

use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use std::{collections::HashSet, fmt};

/// Decode an optional field when present, requiring its concrete type instead of `null`.
pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

// Validate the original bytes before maps/Value can discard duplicate keys.
// Values are traversed without retaining a second copy of the record.
#[derive(Clone, Copy)]
pub(crate) enum JsonShape {
    /// Object without a top-level RPC error marker.
    Object,
    /// Object with a top-level error key, including an explicit null.
    ErrorObject,
    /// Array, primitive or null.
    Other,
}

impl<'de> Deserialize<'de> for JsonShape {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = JsonShape;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON with unique object keys")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<JsonShape, M::Error> {
                let mut keys = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if let Some(key) = keys.replace(key) {
                        let excerpt: String = key.chars().take(80).collect();
                        return Err(de::Error::custom(format!(
                            "duplicate JSON object key {excerpt:?}"
                        )));
                    }

                    map.next_value::<JsonShape>()?;
                }

                Ok(if keys.contains("error") {
                    JsonShape::ErrorObject
                } else {
                    JsonShape::Object
                })
            }

            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<JsonShape, S::Error> {
                while seq.next_element::<JsonShape>()?.is_some() {}
                Ok(JsonShape::Other)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<JsonShape, E> {
                Ok(JsonShape::Other)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<JsonShape, E> {
                Ok(JsonShape::Other)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<JsonShape, E> {
                Ok(JsonShape::Other)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<JsonShape, E> {
                Ok(JsonShape::Other)
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<JsonShape, E> {
                Ok(JsonShape::Other)
            }

            fn visit_unit<E: de::Error>(self) -> Result<JsonShape, E> {
                Ok(JsonShape::Other)
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

pub(crate) fn validate_json(bytes: &[u8]) -> Result<(), serde_json::Error> {
    json_shape(bytes).map(|_| ())
}

/// Check complete JSON and identify an error marker without retaining the document.
pub(crate) fn json_shape(bytes: &[u8]) -> Result<JsonShape, serde_json::Error> {
    serde_json::from_slice(bytes)
}

pub(crate) fn validate_json_reader(reader: impl std::io::Read) -> Result<(), serde_json::Error> {
    serde_json::from_reader::<_, JsonShape>(std::io::BufReader::new(reader)).map(|_| ())
}
