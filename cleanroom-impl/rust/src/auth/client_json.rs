//! I-JSON for clientDataJSON (not the SealLink restricted JCS profile).
use serde::{
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserializer,
};
use serde_json::{Map, Value};
use std::fmt;
struct Node(usize);
fn text_ok(s: &str) -> bool {
    s.chars().all(|c| {
        let n = u32::from(c);
        !(0xfdd0..=0xfdef).contains(&n) && n & 65535 < 65534
    })
}
impl<'de> DeserializeSeed<'de> for Node {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Node {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a finite I-JSON value")
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("nonfinite"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        if !text_ok(v) {
            return Err(E::custom("noncharacter"));
        }
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Value, A::Error> {
        if self.0 >= 16 {
            return Err(de::Error::custom("nesting limit"));
        }
        let mut out = Vec::new();
        while let Some(v) = s.next_element_seed(Node(self.0 + 1))? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Value, A::Error> {
        if self.0 >= 16 {
            return Err(de::Error::custom("nesting limit"));
        }
        let mut out = Map::new();
        while let Some(k) = m.next_key::<String>()? {
            if !text_ok(&k) || out.contains_key(&k) {
                return Err(de::Error::custom("invalid or duplicate key"));
            }
            out.insert(k, m.next_value_seed(Node(self.0 + 1))?);
        }
        Ok(Value::Object(out))
    }
}
pub(super) fn parse(raw: &[u8]) -> Option<Value> {
    let mut d = serde_json::Deserializer::from_str(std::str::from_utf8(raw).ok()?);
    let document = Node(0).deserialize(&mut d).ok()?;
    d.end().ok()?;
    document.is_object().then_some(document)
}
