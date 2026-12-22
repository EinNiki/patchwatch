//! Reading JSON from outside: the sender decides how much there is, the server how much of it it keeps.
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;

/// A list of which reading keeps at most `MAX + 1` entries: enough to see that there are too many, and no more. The check
/// itself stays with the caller, who knows the right words for it.
#[derive(Debug)]
pub struct AtMost<T, const MAX: usize>(pub Vec<T>);

impl<T, const MAX: usize> Default for AtMost<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX: usize> Deref for AtMost<T, MAX> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for AtMost<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_seq(Reader(PhantomData))
    }
}

struct Reader<T, const MAX: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Reader<T, MAX> {
    type Value = AtMost<T, MAX>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Self::Value, A::Error> {
        let mut kept = Vec::new();
        while kept.len() <= MAX {
            match list.next_element()? {
                Some(entry) => kept.push(entry),
                None => return Ok(AtMost(kept)),
            }
        }
        while list.next_element::<IgnoredAny>()?.is_some() {}
        Ok(AtMost(kept))
    }
}

/// The values of these fields of an object as text. What is missing, `null` or not in an object at all is `None`; other
/// fields are skipped without being kept.
pub fn fields<'a, const N: usize>(
    object: Option<&'a RawValue>,
    names: [&str; N],
) -> [Option<&'a RawValue>; N] {
    object
        .and_then(|o| {
            let mut text = serde_json::Deserializer::from_str(o.get());
            text.deserialize_map(Fields(names)).ok()
        })
        .unwrap_or([None; N])
}

struct Fields<'n, const N: usize>([&'n str; N]);

impl<'de, const N: usize> Visitor<'de> for Fields<'_, N> {
    type Value = [Option<&'de RawValue>; N];

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Self::Value, A::Error> {
        let mut found = [None; N];
        while let Some(name) = object.next_key::<String>()? {
            match self.0.iter().position(|n| *n == name) {
                Some(i) => found[i] = object.next_value()?,
                None => {
                    object.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(json: &str) -> serde_json::Result<AtMost<u8, 2>> {
        serde_json::from_str(json)
    }

    #[test]
    fn a_list_within_the_limit_is_kept() {
        assert!(read("[]").unwrap().is_empty());
        assert_eq!(*read("[1,2]").unwrap(), [1, 2]);
    }

    #[test]
    fn one_entry_too_many_is_kept_and_the_rest_is_skipped() {
        assert_eq!(*read("[1,2,3]").unwrap(), [1, 2, 3]);
        assert_eq!(*read(r#"[1,2,3,4,"x",{"y":[]}]"#).unwrap(), [1, 2, 3]);
        assert!(read("[1,2,3,4,").is_err(), "the rest has to be JSON");
    }

    #[test]
    fn anything_but_a_list_of_the_right_entries_is_an_error() {
        for json in ["null", "{}", "1", r#"["x"]"#] {
            assert!(read(json).is_err(), "{json}");
        }
    }

    fn a_and_b(json: &str) -> [Option<String>; 2] {
        let object: &RawValue = serde_json::from_str(json).unwrap();
        fields(Some(object), ["a", "b"]).map(|v| v.map(|v| v.get().to_owned()))
    }

    #[test]
    fn fields_are_found_and_the_others_skipped() {
        let some = |text: &str| Some(text.to_owned());
        for (json, found) in [
            (
                r#"{"x":{"a":1},"b":[1, 2],"a":"t"}"#,
                [some(r#""t""#), some("[1, 2]")],
            ),
            (
                r#"{"\u0061":{"b":null},"b":null}"#,
                [some(r#"{"b":null}"#), None],
            ),
            // As in every other JSON reader the last one counts.
            (r#"{"a":1,"a":2}"#, [some("2"), None]),
            ("{}", [None, None]),
        ] {
            assert_eq!(a_and_b(json), found, "{json}");
        }
    }

    #[test]
    fn only_objects_have_fields() {
        for json in ["null", r#""a""#, "1", "[1,2]", r#"[{"a":1}]"#] {
            assert_eq!(a_and_b(json), [None, None], "{json}");
        }
        assert!(fields(None, ["a"])[0].is_none());
    }
}
