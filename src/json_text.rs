//! A value's JSON text, written from typed data, every object's members in
//! key order.
//!
//! Every response of this server is written here. The text is the one its
//! answers have always had: each object's members in key order, as a
//! `serde_json::Value` holds them (`serde_json`'s map is ordered by key, no
//! `preserve_order`), and every scalar as that value writes it. It is
//! written without making the value: a sequence, a byte field's numbers
//! among them, goes straight into the text, and an object holds each of its
//! members only as text until it writes them in order. A response's peak
//! memory is so a small multiple of its length.

use std::collections::BTreeMap;

use serde::ser::{self, Serialize};
use serde_json::{Error, Value};

/// `value`'s JSON text.
pub fn to_string<T: Serialize + ?Sized>(value: &T) -> Result<String, Error> {
    let mut out = Vec::new();
    write(&mut out, value)?;
    Ok(utf8(out))
}

/// `value`'s JSON text, written at the end of `out`.
pub fn write<T: Serialize + ?Sized>(out: &mut Vec<u8>, value: &T) -> Result<(), Error> {
    value.serialize(Text { out })
}

/// Text this module wrote, as a string. Only whole JSON texts of strings
/// and numbers are written, which are UTF-8.
pub(crate) fn utf8(out: Vec<u8>) -> String {
    String::from_utf8(out).expect("JSON text is UTF-8")
}

/// A scalar as `serde_json` writes it.
fn plain<T: Serialize + ?Sized>(out: &mut Vec<u8>, value: &T) -> Result<(), Error> {
    serde_json::to_writer(out, value)
}

/// A map key as `serde_json::Value` holds it: a string, or a number, a
/// boolean or a unit variant as its text; anything else is the error the
/// value gives.
fn key_text<K: Serialize + ?Sized>(key: &K) -> Result<String, Error> {
    struct One<'k, K: ?Sized>(&'k K);
    impl<K: Serialize + ?Sized> Serialize for One<'_, K> {
        fn serialize<S: ser::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use ser::SerializeMap;
            let mut map = s.serialize_map(Some(1))?;
            map.serialize_entry(self.0, &())?;
            map.end()
        }
    }
    match serde_json::to_value(One(key))? {
        Value::Object(map) => Ok(map.into_iter().next().map(|(k, _)| k).unwrap_or_default()),
        _ => Err(ser::Error::custom("a map key that is not text")),
    }
}

struct Text<'a> {
    out: &'a mut Vec<u8>,
}

/// A sequence, written as its elements come; `close` ends it.
pub struct Seq<'a> {
    out: &'a mut Vec<u8>,
    first: bool,
    close: &'static [u8],
}

/// An object's members, each held as its text until the object is written,
/// in key order (a key given twice holds its last value, as a map does);
/// `close` ends it.
pub struct Members<'a> {
    out: &'a mut Vec<u8>,
    members: BTreeMap<String, Vec<u8>>,
    key: Option<String>,
    close: &'static [u8],
}

impl<'a> Text<'a> {
    fn seq(self, len: Option<usize>, close: &'static [u8]) -> Seq<'a> {
        // At most four characters an element for a byte field ("255,"),
        // reserved at once so that the text is not copied as it grows.
        self.out
            .reserve(len.unwrap_or(0).saturating_mul(4).saturating_add(2));
        self.out.push(b'[');
        Seq {
            out: self.out,
            first: true,
            close,
        }
    }

    fn members(self, close: &'static [u8]) -> Members<'a> {
        Members {
            out: self.out,
            members: BTreeMap::new(),
            key: None,
            close,
        }
    }

    /// `{"variant":`, the opening of a variant with a value, as the value
    /// holds it: an object of one member.
    fn variant(&mut self, variant: &str) -> Result<(), Error> {
        self.out.push(b'{');
        plain(self.out, variant)?;
        self.out.push(b':');
        Ok(())
    }
}

impl<'a> ser::Serializer for Text<'a> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Seq<'a>;
    type SerializeTuple = Seq<'a>;
    type SerializeTupleStruct = Seq<'a>;
    type SerializeTupleVariant = Seq<'a>;
    type SerializeMap = Members<'a>;
    type SerializeStruct = Members<'a>;
    type SerializeStructVariant = Members<'a>;

    fn serialize_bool(self, v: bool) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_i8(self, v: i8) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_i16(self, v: i16) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_i32(self, v: i32) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_i64(self, v: i64) -> Result<(), Error> {
        plain(self.out, &v)
    }
    // A 128-bit number as the value holds it: refused past 64 bits.
    fn serialize_i128(self, v: i128) -> Result<(), Error> {
        plain(self.out, &serde_json::to_value(v)?)
    }
    fn serialize_u8(self, v: u8) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_u16(self, v: u16) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_u32(self, v: u32) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_u64(self, v: u64) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_u128(self, v: u128) -> Result<(), Error> {
        plain(self.out, &serde_json::to_value(v)?)
    }
    // The value holds an `f32` as the `f64` it widens to, and writes that.
    fn serialize_f32(self, v: f32) -> Result<(), Error> {
        plain(self.out, &f64::from(v))
    }
    fn serialize_f64(self, v: f64) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_char(self, v: char) -> Result<(), Error> {
        plain(self.out, &v)
    }
    fn serialize_str(self, v: &str) -> Result<(), Error> {
        plain(self.out, v)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<(), Error> {
        use ser::SerializeSeq;
        let mut seq = self.seq(Some(v.len()), b"]");
        for b in v {
            seq.serialize_element(b)?;
        }
        seq.end()
    }
    fn serialize_none(self) -> Result<(), Error> {
        self.serialize_unit()
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Error> {
        self.out.extend_from_slice(b"null");
        Ok(())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Error> {
        self.serialize_unit()
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<(), Error> {
        plain(self.out, variant)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        mut self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.variant(variant)?;
        write(self.out, value)?;
        self.out.push(b'}');
        Ok(())
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Seq<'a>, Error> {
        Ok(self.seq(len, b"]"))
    }
    fn serialize_tuple(self, len: usize) -> Result<Seq<'a>, Error> {
        Ok(self.seq(Some(len), b"]"))
    }
    fn serialize_tuple_struct(self, _name: &'static str, len: usize) -> Result<Seq<'a>, Error> {
        Ok(self.seq(Some(len), b"]"))
    }
    fn serialize_tuple_variant(
        mut self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Seq<'a>, Error> {
        self.variant(variant)?;
        Ok(self.seq(Some(len), b"]}"))
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Members<'a>, Error> {
        Ok(self.members(b"}"))
    }
    fn serialize_struct(self, name: &'static str, _len: usize) -> Result<Members<'a>, Error> {
        // `serde_json`'s raw text is a struct of this name; the value would
        // parse it, and no answer holds one.
        if name == "$serde_json::private::RawValue" {
            return Err(ser::Error::custom("raw JSON text in an answer"));
        }
        Ok(self.members(b"}"))
    }
    fn serialize_struct_variant(
        mut self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Members<'a>, Error> {
        self.variant(variant)?;
        Ok(self.members(b"}}"))
    }
}

impl Seq<'_> {
    fn element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        if !self.first {
            self.out.push(b',');
        }
        self.first = false;
        write(self.out, value)
    }
    fn close(self) -> Result<(), Error> {
        self.out.extend_from_slice(self.close);
        Ok(())
    }
}

impl ser::SerializeSeq for Seq<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.element(value)
    }
    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl ser::SerializeTuple for Seq<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.element(value)
    }
    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl ser::SerializeTupleStruct for Seq<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.element(value)
    }
    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl ser::SerializeTupleVariant for Seq<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.element(value)
    }
    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl Members<'_> {
    fn member<T: Serialize + ?Sized>(&mut self, key: String, value: &T) -> Result<(), Error> {
        let mut text = Vec::new();
        write(&mut text, value)?;
        self.members.insert(key, text);
        Ok(())
    }

    /// The object written in key order, each member's text let go as it is
    /// written.
    fn close(self) -> Result<(), Error> {
        let Members {
            out,
            members,
            close,
            ..
        } = self;
        // Room for every member and the punctuation, with a little over for
        // whatever closes around it, reserved at once.
        let room = members
            .iter()
            .map(|(k, v)| k.len() + v.len() + 8)
            .sum::<usize>();
        out.reserve(room + close.len() + 16);
        out.push(b'{');
        for (at, (key, text)) in members.into_iter().enumerate() {
            if at > 0 {
                out.push(b',');
            }
            plain(out, &key)?;
            out.push(b':');
            out.extend_from_slice(&text);
        }
        out.extend_from_slice(close);
        Ok(())
    }
}

impl ser::SerializeMap for Members<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Error> {
        self.key = Some(key_text(key)?);
        Ok(())
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        let key = self
            .key
            .take()
            .ok_or_else(|| <Error as ser::Error>::custom("a map value with no key"))?;
        self.member(key, value)
    }
    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl ser::SerializeStruct for Members<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.member(key.to_string(), value)
    }
    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl ser::SerializeStructVariant for Members<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.member(key.to_string(), value)
    }
    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use serde_json::json;
    use std::collections::HashMap;

    /// The text the answers had before 0.8.1: the value made first, then
    /// written.
    fn through_a_value<T: Serialize>(value: &T) -> String {
        serde_json::to_string(&serde_json::to_value(value).unwrap()).unwrap()
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    enum Kind {
        Unit,
        Newtype(u8),
        Tuple(u8, String),
        Fields { zeta: u8, alpha: Vec<u8> },
    }

    #[derive(Serialize)]
    struct Inner {
        z: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        skipped: Option<u8>,
        a: (),
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Outer {
        zeta_bytes: Vec<u8>,
        #[serde(with = "serde_bytes_like")]
        as_bytes: Vec<u8>,
        beta: Inner,
        #[serde(flatten)]
        flat: Inner,
        kinds: Vec<Kind>,
        text: String,
        float: f64,
        narrow: f32,
        nan: f64,
        neg: i64,
        big: u64,
        map: HashMap<u32, bool>,
        keyed: BTreeMap<String, Value>,
        ch: char,
    }

    mod serde_bytes_like {
        pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(v)
        }
    }

    /// Every shape serde writes is written as the value wrote it, byte for
    /// byte: members in key order at every depth (flattened ones among
    /// them), numbers, floats, escapes, variants, map keys.
    #[test]
    fn the_text_is_the_values_text() {
        let outer = Outer {
            zeta_bytes: vec![0, 9, 10, 99, 100, 255],
            as_bytes: vec![1, 2, 3],
            beta: Inner {
                z: Some(1),
                skipped: None,
                a: (),
            },
            flat: Inner {
                z: None,
                skipped: Some(2),
                a: (),
            },
            kinds: vec![
                Kind::Unit,
                Kind::Newtype(3),
                Kind::Tuple(4, "t".into()),
                Kind::Fields {
                    zeta: 5,
                    alpha: vec![6],
                },
            ],
            text: "quote \" slash \\ tab \t nul \u{0} é 𝄞 </script>".into(),
            float: 0.1,
            narrow: 0.1,
            nan: f64::NAN,
            neg: i64::MIN,
            big: u64::MAX,
            map: (0..20).map(|k| (k * 7, k % 2 == 0)).collect(),
            keyed: [
                (
                    "b".to_string(),
                    json!({"y": [1, {"d": 1, "c": 2}], "x": null}),
                ),
                ("a".to_string(), json!("s")),
                ("B".to_string(), json!(1.5)),
            ]
            .into_iter()
            .collect(),
            ch: 'é',
        };
        assert_eq!(to_string(&outer).unwrap(), through_a_value(&outer));
        for v in [
            json!(null),
            json!([]),
            json!({}),
            json!([[], {}, [{}]]),
            json!({"": 1, "a": {"": []}}),
        ] {
            assert_eq!(to_string(&v).unwrap(), through_a_value(&v));
        }
    }

    /// A key given twice keeps its last value, as the value's map keeps it.
    #[test]
    fn a_key_given_twice_keeps_its_last_value() {
        #[derive(Serialize)]
        struct Twice {
            a: u8,
            #[serde(flatten)]
            more: BTreeMap<String, u8>,
        }
        let twice = Twice {
            a: 1,
            more: [("a".to_string(), 2), ("b".to_string(), 3)].into(),
        };
        assert_eq!(to_string(&twice).unwrap(), through_a_value(&twice));
        assert_eq!(to_string(&twice).unwrap(), r#"{"a":2,"b":3}"#);
    }

    /// What the value refuses, the text refuses: a key that is not text,
    /// a number past 64 bits.
    #[test]
    fn what_the_value_refuses_is_refused() {
        let map: HashMap<Vec<u8>, u8> = [(vec![1], 1)].into();
        assert!(serde_json::to_value(&map).is_err());
        assert!(to_string(&map).is_err());
        assert!(serde_json::to_value(u128::MAX).is_err());
        assert!(to_string(&u128::MAX).is_err());
        assert_eq!(to_string(&7u128).unwrap(), "7");
    }
}
