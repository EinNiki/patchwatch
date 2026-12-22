//! Lists from outside: the sender decides how long they are, the server how much of them it keeps.
use serde::de::{Deserialize, Deserializer, IgnoredAny, SeqAccess, Visitor};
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
}
