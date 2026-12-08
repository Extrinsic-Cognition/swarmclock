//! The bytes every object of the contract is made of: little-endian, no padding, no NaN.
//!
//! Every object starts with the same 12-byte head:
//!   0  [u8; 4]  magic (the kind: ESMH mesh, ESCL clip, ESTX texture, ESMT material, ESFR frame)
//!   4  u8       major (0)
//!   5  u8       minor (1)
//!   6  u16      flags (0 in 0.1; a reader refuses none it does not know, a writer of 0.1 writes 0)
//!   8  u32      the body's length in bytes (the object is 12 + this, exactly)
//! A reader of minor m given an object of minor > m reads what it knows and skips the body's tail (a newer minor only appends); an object
//! of its own minor with bytes left over is refused (one object, one encoding).
use crate::{Error, Name, SCENE_MAJOR, SCENE_MINOR};

pub const HEAD: usize = 12;

#[derive(Default)]
pub struct Writer {
    pub b: Vec<u8>,
}

impl Writer {
    pub fn u8(&mut self, v: u8) {
        self.b.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i16(&mut self, v: i16) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i32(&mut self, v: i32) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    /// a double, refused when it is not a number (for a pack's own tables; no form of the scene carries one)
    pub fn f64(&mut self, v: f64) -> Result<(), Error> {
        if v.is_nan() {
            return Err(Error::NaN);
        }
        self.b.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    /// a float, refused when it is not a number
    pub fn f32(&mut self, v: f32) -> Result<(), Error> {
        if v.is_nan() {
            return Err(Error::NaN);
        }
        self.b.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    pub fn f32s(&mut self, v: &[f32]) -> Result<(), Error> {
        v.iter().try_for_each(|&x| self.f32(x))
    }
    pub fn name(&mut self, n: &Name) {
        self.b.extend_from_slice(n);
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.b.extend_from_slice(v);
    }
}

/// an object: the head then the body
pub fn object(magic: &[u8; 4], body: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u32::try_from(body.len()).map_err(|_| Error::Range("body length"))?;
    let mut o = Vec::with_capacity(HEAD + body.len());
    o.extend_from_slice(magic);
    o.push(SCENE_MAJOR);
    o.push(SCENE_MINOR);
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&len.to_le_bytes());
    o.extend_from_slice(body);
    Ok(o)
}

/// an object's body (its head checked) and its minor
pub fn body<'a>(magic: &[u8; 4], b: &'a [u8]) -> Result<(&'a [u8], u8), Error> {
    if b.len() < HEAD {
        return Err(Error::Short);
    }
    let m: [u8; 4] = b[0..4].try_into().unwrap();
    if &m != magic {
        return Err(Error::Magic(m));
    }
    if b[4] != SCENE_MAJOR {
        return Err(Error::Major(b[4]));
    }
    let len = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
    match (b.len() - HEAD).cmp(&len) {
        std::cmp::Ordering::Less => Err(Error::Short),
        std::cmp::Ordering::Greater => Err(Error::Trailing),
        std::cmp::Ordering::Equal => Ok((&b[HEAD..], b[5])),
    }
}

pub struct Reader<'a> {
    pub b: &'a [u8],
    pub at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, at: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::Short)?;
        if end > self.b.len() {
            return Err(Error::Short);
        }
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn i16(&mut self) -> Result<i16, Error> {
        Ok(i16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn i32(&mut self) -> Result<i32, Error> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn f64(&mut self) -> Result<f64, Error> {
        let v = f64::from_le_bytes(self.take(8)?.try_into().unwrap());
        if v.is_nan() {
            return Err(Error::NaN);
        }
        Ok(v)
    }
    pub fn f32(&mut self) -> Result<f32, Error> {
        let v = f32::from_le_bytes(self.take(4)?.try_into().unwrap());
        if v.is_nan() {
            return Err(Error::NaN);
        }
        Ok(v)
    }
    pub fn f32s<const N: usize>(&mut self) -> Result<[f32; N], Error> {
        let mut o = [0f32; N];
        for v in o.iter_mut() {
            *v = self.f32()?;
        }
        Ok(o)
    }
    pub fn name(&mut self) -> Result<Name, Error> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    pub fn left(&self) -> usize {
        self.b.len() - self.at
    }
    /// the body read to its end: nothing left at the reader's own minor; a newer minor's tail skipped
    pub fn end(&self, minor: u8) -> Result<(), Error> {
        if self.left() > 0 && minor <= SCENE_MINOR {
            return Err(Error::Trailing);
        }
        Ok(())
    }
}

/// a count read and held to a limit before anything is reserved for it
pub fn limit(n: usize, max: usize, what: &'static str) -> Result<usize, Error> {
    if n > max {
        return Err(Error::Range(what));
    }
    Ok(n)
}
