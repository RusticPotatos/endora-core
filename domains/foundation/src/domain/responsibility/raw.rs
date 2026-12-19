//! `Raw`: the loosely typed input value of the responsibility contract.
//!
//! The contract's refusal rules are about types as much as values (a bool is not an integer, NaN
//! is not an epoch, a lone surrogate is not text), so every pure function takes `Raw` at its edge
//! and narrows it to a typed value itself. Nothing here reads a clock, a file or a socket.

/// One Unicode scalar value or a lone surrogate, as a number.
pub type CodePoint = u32;

/// A loosely typed value, shaped like a decoded JSON document.
#[derive(Debug, Clone, PartialEq)]
pub enum Raw {
    /// No value.
    Null,
    /// A boolean. Never an integer, whatever its value.
    Bool(bool),
    /// An integer inside the signed 64 bit range.
    Int(i64),
    /// Decimal text of an integer outside the signed 64 bit range.
    BigInt(String),
    /// A float, including NaN and both infinities.
    Float(f64),
    /// Text as code points. It may hold a lone surrogate, so it is not a `String`; text that
    /// holds one is never valid text for any rule of the contract.
    Text(Vec<CodePoint>),
    /// A list.
    List(Vec<Raw>),
    /// A map with text keys, in the order the keys were given.
    Map(Vec<(String, Raw)>),
}

impl Raw {
    /// Text from a Rust string.
    #[must_use]
    pub fn text(value: &str) -> Self {
        Self::Text(value.chars().map(u32::from).collect())
    }

    /// A map from `(key, value)` pairs.
    #[must_use]
    pub fn map(pairs: Vec<(&str, Self)>) -> Self {
        Self::Map(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    /// An optional value: `Null` when absent.
    #[must_use]
    pub fn opt<T, F: FnOnce(T) -> Self>(value: Option<T>, wrap: F) -> Self {
        value.map_or(Self::Null, wrap)
    }

    /// The text as a `String`, or `None` when this is not text or holds a lone surrogate (or a
    /// number past the Unicode range): such text is never a valid string.
    #[must_use]
    pub fn as_text(&self) -> Option<String> {
        match self {
            Self::Text(points) => points.iter().map(|&c| char::from_u32(c)).collect(),
            _ => None,
        }
    }

    /// Whether this is text equal to `value`.
    #[must_use]
    pub fn eq_text(&self, value: &str) -> bool {
        matches!(self, Self::Text(points) if points.iter().copied().eq(value.chars().map(u32::from)))
    }

    /// The integer, when this is an `Int` (a bool is not an integer).
    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }

    /// Whether this is an integer of any size (`Int` or `BigInt`, never a bool).
    #[must_use]
    pub const fn is_int(&self) -> bool {
        matches!(self, Self::Int(_) | Self::BigInt(_))
    }

    /// The integer widened to `i128`, saturating a `BigInt` past that range at its sign.
    #[must_use]
    pub fn as_wide_int(&self) -> Option<i128> {
        match self {
            Self::Int(value) => Some(i128::from(*value)),
            Self::BigInt(text) => Some(wide(text)),
            _ => None,
        }
    }

    /// The value under `key` in a map (the first one, if a key repeats).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Whether a map holds `key`.
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// The items of a list.
    #[must_use]
    pub fn as_list(&self) -> Option<&[Self]> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }

    /// The pairs of a map.
    #[must_use]
    pub fn as_map(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Map(pairs) => Some(pairs),
            _ => None,
        }
    }

    /// Truth as the reference engine tests it: null, false, zero, empty text, an empty list
    /// and an empty map are false; everything else (NaN included) is true.
    #[must_use]
    pub fn truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(value) => *value,
            Self::Int(value) => *value != 0,
            Self::BigInt(_) => true,
            Self::Float(value) => *value != 0.0,
            Self::Text(points) => !points.is_empty(),
            Self::List(items) => !items.is_empty(),
            Self::Map(pairs) => !pairs.is_empty(),
        }
    }

    /// Equality as the reference engine tests it: numbers compare by value across `Bool`,
    /// `Int`, `BigInt` and `Float`; everything else compares structurally.
    #[must_use]
    pub fn loose_eq(&self, other: &Self) -> bool {
        match (self.exact(), other.exact()) {
            // Two integers (or bools) compare as integers: an `f64` cannot tell apart two
            // integers above 2^53.
            (Some(a), Some(b)) => a == b,
            _ => match (self.number(), other.number()) {
                // Integers too wide for an `i128` compare by their text, not as saturated floats.
                (Some(_), Some(_))
                    if matches!((self, other), (Self::BigInt(_), Self::BigInt(_))) =>
                {
                    self == other
                }
                (Some(a), Some(b)) => a == b,
                (None, None) => self == other,
                _ => false,
            },
        }
    }

    /// The exact integer value of a `Bool`, an `Int` or a `BigInt` that fits an `i128`.
    fn exact(&self) -> Option<i128> {
        match self {
            Self::Bool(value) => Some(i128::from(*value)),
            Self::Int(value) => Some(i128::from(*value)),
            Self::BigInt(text) => text.parse::<i128>().ok(),
            _ => None,
        }
    }

    fn number(&self) -> Option<f64> {
        match self {
            Self::Bool(value) => Some(if *value { 1.0 } else { 0.0 }),
            Self::Int(value) => Some(*value as f64),
            Self::BigInt(text) => Some(wide(text) as f64),
            Self::Float(value) => Some(*value),
            _ => None,
        }
    }
}

/// Decimal text to `i128`, saturating at the sign when it does not fit (or is not decimal).
fn wide(text: &str) -> i128 {
    text.parse::<i128>().unwrap_or(if text.starts_with('-') {
        i128::MIN
    } else {
        i128::MAX
    })
}

/// Something with a wire form: the JSON-shaped value the golden vectors pin.
pub trait ToRaw {
    /// The wire form.
    fn to_raw(&self) -> Raw;
}

impl ToRaw for String {
    fn to_raw(&self) -> Raw {
        Raw::text(self)
    }
}

impl ToRaw for i64 {
    fn to_raw(&self) -> Raw {
        Raw::Int(*self)
    }
}

impl ToRaw for bool {
    fn to_raw(&self) -> Raw {
        Raw::Bool(*self)
    }
}

impl<T: ToRaw> ToRaw for Vec<T> {
    fn to_raw(&self) -> Raw {
        Raw::List(self.iter().map(ToRaw::to_raw).collect())
    }
}

impl<T: ToRaw> ToRaw for Option<T> {
    fn to_raw(&self) -> Raw {
        self.as_ref().map_or(Raw::Null, ToRaw::to_raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surrogates_are_never_text() {
        assert_eq!(
            Raw::Text(vec![0xD7FF]).as_text(),
            Some("\u{D7FF}".to_owned())
        );
        assert_eq!(Raw::Text(vec![0xD800]).as_text(), None);
        assert_eq!(Raw::Text(vec![0xDFFF]).as_text(), None);
        assert_eq!(
            Raw::Text(vec![0xE000]).as_text(),
            Some("\u{E000}".to_owned())
        );
        assert_eq!(Raw::Text(vec![0x11_0000]).as_text(), None);
    }

    #[test]
    fn bools_are_not_integers_but_compare_loosely() {
        assert_eq!(Raw::Bool(true).as_int(), None);
        assert!(!Raw::Bool(true).is_int());
        assert!(Raw::Bool(true).loose_eq(&Raw::Int(1)));
        assert!(!Raw::text("1").loose_eq(&Raw::Int(1)));
        assert_eq!(
            Raw::BigInt("9223372036854775808".to_owned()).as_wide_int(),
            Some(9_223_372_036_854_775_808)
        );
    }
}
