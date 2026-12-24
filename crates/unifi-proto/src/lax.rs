//! Reading JSON whose types are not certain: a value of another type counts
//! as missing instead of failing the whole report, lists keep a bounded
//! number of entries, and nothing unknown is stored.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// Longest text kept, in bytes.
const MAX_TEXT: usize = 128;

/// One JSON value without its contents if it is a list or an object.
#[derive(Debug, Default)]
pub enum Scalar {
    #[default]
    None,
    Bool(bool),
    Int(i64),
    Text(String),
}

impl Scalar {
    pub fn text(self) -> String {
        match self {
            Scalar::Text(s) => s,
            Scalar::Int(n) => n.to_string(),
            _ => String::new(),
        }
    }

    pub fn u64(&self) -> u64 {
        match self {
            Scalar::Int(n) => (*n).try_into().unwrap_or(0),
            Scalar::Text(s) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }

    /// A smaller number; one that does not fit counts as missing.
    pub fn num<T: TryFrom<u64> + Default>(&self) -> T {
        self.u64().try_into().unwrap_or_default()
    }

    /// One that may be below zero; one that does not fit counts as missing.
    pub fn signed(&self) -> i32 {
        match self {
            Scalar::Int(n) => (*n).try_into().unwrap_or(0),
            Scalar::Text(s) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }

    pub fn bool(&self) -> bool {
        match self {
            Scalar::Bool(b) => *b,
            Scalar::Int(n) => *n != 0,
            Scalar::Text(s) => s == "true",
            Scalar::None => false,
        }
    }
}

/// Text without control characters, cut to [`MAX_TEXT`].
pub fn clean(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_TEXT {
            break;
        }
        out.push(c);
    }
    out
}

fn drain_seq<'de, A: SeqAccess<'de>>(mut a: A) -> Result<(), A::Error> {
    while a.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

fn drain_map<'de, A: MapAccess<'de>>(mut a: A) -> Result<(), A::Error> {
    while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}

/// Visitor methods for scalars that mean "missing" here.
macro_rules! scalars_are {
    ($v:expr) => {
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok($v)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok($v)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok($v)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok($v)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok($v)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok($v)
        }
    };
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Scalar;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Scalar, E> {
                Ok(Scalar::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Scalar, E> {
                Ok(Scalar::Int(v))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Scalar, E> {
                Ok(i64::try_from(v).map_or(Scalar::None, Scalar::Int))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Scalar, E> {
                // Saturates; NaN is not JSON.
                Ok(Scalar::Int(v as i64))
            }
            fn visit_str<E>(self, v: &str) -> Result<Scalar, E> {
                Ok(Scalar::Text(clean(v)))
            }
            fn visit_unit<E>(self) -> Result<Scalar, E> {
                Ok(Scalar::None)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<Scalar, A::Error> {
                drain_seq(a).map(|()| Scalar::None)
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Scalar, A::Error> {
                drain_map(a).map(|()| Scalar::None)
            }
        }
        d.deserialize_any(V)
    }
}

/// An object read field by field.
pub trait Record: Default {
    /// Takes the value of `key` from `m`; must read exactly one value.
    fn field<'de, A: MapAccess<'de>>(&mut self, key: &str, m: &mut A) -> Result<(), A::Error>;
}

/// Reads a [`Record`]; `None` if the value is no object.
pub struct Object<T>(pub Option<T>);

impl<'de, T: Record> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Record> Visitor<'de> for V<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            scalars_are!(Object(None));
            fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<Object<T>, A::Error> {
                drain_seq(a).map(|()| Object(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Object<T>, A::Error> {
                let mut t = T::default();
                while let Some(key) = m.next_key::<Scalar>()? {
                    t.field(&key.text(), &mut m)?;
                }
                Ok(Object(Some(t)))
            }
        }
        d.deserialize_any(V(PhantomData))
    }
}

/// The first `N` objects of a list; empty if the value is no list.
pub struct List<T, const N: usize>(pub Vec<T>);

impl<'de, T: Record, const N: usize> Deserialize<'de> for List<T, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const N: usize>(PhantomData<T>);
        impl<'de, T: Record, const N: usize> Visitor<'de> for V<T, N> {
            type Value = List<T, N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            scalars_are!(List(Vec::new()));
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<List<T, N>, A::Error> {
                let mut list = Vec::new();
                while list.len() < N {
                    match a.next_element::<Object<T>>()? {
                        Some(Object(Some(t))) => list.push(t),
                        Some(Object(None)) => {}
                        None => return Ok(List(list)),
                    }
                }
                drain_seq(a).map(|()| List(list))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<List<T, N>, A::Error> {
                drain_map(a).map(|()| List(Vec::new()))
            }
        }
        d.deserialize_any(V::<T, N>(PhantomData))
    }
}
