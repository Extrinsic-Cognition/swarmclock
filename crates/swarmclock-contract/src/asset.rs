//! `scene/0.1`'s ASSETS. Each is one object (the head of [`crate::codec`] then its body), named by the sha256 of its whole bytes, baked where
//! the game's files are (the publisher, the streamer) and fetched once by a viewer. No row of any game and no raw game file is one of them.
use crate::codec::{body, limit, object, Reader, Writer};
use crate::{Error, Name};

pub const MESH: &[u8; 4] = b"ESMH";
pub const CLIP: &[u8; 4] = b"ESCL";
pub const TEXTURE: &[u8; 4] = b"ESTX";
pub const MATERIAL: &[u8; 4] = b"ESMT";

/// THE PAINTER'S VERTEX, 24 bytes (the layout the phone's painter already uploads, harmony-osrs gpu.rs):
///   0  f32 x 3  position in the mesh's own space (the instance's transform takes it to the scene's metres)
///   12 u8 x 4   r g b (the lit colour; under a texture, the light alone), a (the face's opacity, 255 solid)
///   16 f16 x 2  u v (repeat-wrapped)
///   20 i16      texture layer: an index into the mesh's own `layers` (-1: none)
///   22 u8       level (the storey it stands on; an instance's `level` replaces it when posed)
///   23 u8       rank (the face's drawing priority among faces at the same depth, 0 when the game has none)
pub const VERTEX: usize = 24;

pub const MAX_VERTICES: usize = 1 << 22;
pub const MAX_INDICES: usize = 3 << 22;
pub const MAX_LAYERS: usize = 4096;
pub const MAX_JOINTS: usize = 256;
pub const MAX_CLIP_VALUES: usize = 1 << 24;
pub const MAX_TEXTURE_SIDE: u16 = 4096;

/// a mesh: the painter's vertices, one joint a vertex, triangles (the solid ones first, then the see-through)
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Mesh {
    /// its MATERIAL object; all zeros: the default (baked vertex colour, opaque by the vertex's alpha, one-sided)
    pub material: Name,
    /// its TEXTURE objects; a vertex's layer is an index into this list
    pub layers: Vec<Name>,
    /// how many joints its vertices name (0: rigid, every joint byte 0, a pose ignored)
    pub joints: u16,
    /// VERTEX bytes a vertex
    pub vertices: Vec<u8>,
    /// one joint a vertex (each below max(joints, 1))
    pub joint: Vec<u8>,
    /// three a triangle, each below the vertex count
    pub indices: Vec<u32>,
    /// how many of `indices` are the solid triangles' (a multiple of 3)
    pub solid: u32,
}

/// one vertex of the painter's layout, read
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Vertex {
    pub pos: [f32; 3],
    pub rgba: [u8; 4],
    pub uv: [u16; 2],
    pub layer: i16,
    pub level: u8,
    pub rank: u8,
}

impl Vertex {
    pub fn read(v: &[u8]) -> Vertex {
        let f = |o: usize| f32::from_le_bytes(v[o..o + 4].try_into().unwrap());
        let h = |o: usize| u16::from_le_bytes(v[o..o + 2].try_into().unwrap());
        Vertex {
            pos: [f(0), f(4), f(8)],
            rgba: v[12..16].try_into().unwrap(),
            uv: [h(16), h(18)],
            layer: i16::from_le_bytes(v[20..22].try_into().unwrap()),
            level: v[22],
            rank: v[23],
        }
    }
    pub fn write(&self) -> [u8; VERTEX] {
        let mut o = [0u8; VERTEX];
        for k in 0..3 {
            o[4 * k..4 * k + 4].copy_from_slice(&self.pos[k].to_le_bytes());
        }
        o[12..16].copy_from_slice(&self.rgba);
        o[16..18].copy_from_slice(&self.uv[0].to_le_bytes());
        o[18..20].copy_from_slice(&self.uv[1].to_le_bytes());
        o[20..22].copy_from_slice(&self.layer.to_le_bytes());
        o[22] = self.level;
        o[23] = self.rank;
        o
    }
}

impl Mesh {
    pub fn vertex_count(&self) -> usize {
        self.vertices.len() / VERTEX
    }

    fn check(&self) -> Result<(), Error> {
        let nv = self.vertex_count();
        if self.vertices.len() % VERTEX != 0 || self.joint.len() != nv {
            return Err(Error::Range("mesh vertices"));
        }
        limit(nv, MAX_VERTICES, "mesh vertices")?;
        limit(self.indices.len(), MAX_INDICES, "mesh indices")?;
        limit(self.layers.len(), MAX_LAYERS, "mesh layers")?;
        limit(self.joints as usize, MAX_JOINTS, "mesh joints")?;
        if self.indices.len() % 3 != 0 || self.solid as usize > self.indices.len() || self.solid % 3 != 0 {
            return Err(Error::Range("mesh triangles"));
        }
        if self.indices.iter().any(|&i| i as usize >= nv) {
            return Err(Error::Range("mesh index"));
        }
        let top = (self.joints.max(1)) as usize;
        if self.joint.iter().any(|&j| j as usize >= top) {
            return Err(Error::Range("mesh joint"));
        }
        for v in self.vertices.chunks_exact(VERTEX) {
            let v = Vertex::read(v);
            if v.pos.iter().any(|x| x.is_nan()) {
                return Err(Error::NaN);
            }
            if v.layer < -1 || v.layer >= 0 && v.layer as usize >= self.layers.len() {
                return Err(Error::Range("mesh vertex layer"));
            }
        }
        Ok(())
    }

    /// body: material, layers (u16 n, n names), joints u16, vertices (u32 n, n x 24 bytes), joints a vertex (n bytes),
    /// indices (u32 n, u32 solid, n x u32)
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.name(&self.material);
        w.u16(self.layers.len() as u16);
        self.layers.iter().for_each(|n| w.name(n));
        w.u16(self.joints);
        w.u32(self.vertex_count() as u32);
        w.bytes(&self.vertices);
        w.bytes(&self.joint);
        w.u32(self.indices.len() as u32);
        w.u32(self.solid);
        self.indices.iter().for_each(|&i| w.u32(i));
        object(MESH, &w.b)
    }

    pub fn decode(b: &[u8]) -> Result<Mesh, Error> {
        let (b, minor) = body(MESH, b)?;
        let mut r = Reader::new(b);
        let material = r.name()?;
        let nl = limit(r.u16()? as usize, MAX_LAYERS, "mesh layers")?;
        let layers = (0..nl).map(|_| r.name()).collect::<Result<_, _>>()?;
        let joints = r.u16()?;
        let nv = limit(r.u32()? as usize, MAX_VERTICES, "mesh vertices")?;
        let vertices = r.take(nv * VERTEX)?.to_vec();
        let joint = r.take(nv)?.to_vec();
        let ni = limit(r.u32()? as usize, MAX_INDICES, "mesh indices")?;
        let solid = r.u32()?;
        let indices = (0..ni).map(|_| r.u32()).collect::<Result<_, _>>()?;
        r.end(minor)?;
        let m = Mesh { material, layers, joints, vertices, joint, indices, solid };
        m.check()?;
        Ok(m)
    }
}

/// how a clip goes between keys
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Between {
    /// the last key at or before the time holds until the next
    Step = 0,
    /// each of the twelve values lerped by itself (see [`crate::skin::sample`] for the exact arithmetic)
    Linear = 1,
}

/// a 3x4 affine transform, three rows of four: p' = M . [p, 1]
pub type Rows = [f32; 12];

/// a clip: each key a time (seconds from the clip's start) and one transform a joint (mesh space to mesh space)
#[derive(Clone, Debug, PartialEq)]
pub struct Clip {
    pub joints: u16,
    pub between: Between,
    /// strictly ascending, the first at or after 0
    pub times: Vec<f32>,
    /// times.len() x joints, key-major
    pub rows: Vec<Rows>,
}

impl Clip {
    fn check(&self) -> Result<(), Error> {
        let (nj, nk) = (self.joints as usize, self.times.len());
        if nj == 0 || nk == 0 {
            return Err(Error::Range("clip empty"));
        }
        limit(nj, MAX_JOINTS, "clip joints")?;
        limit(nk.saturating_mul(nj).saturating_mul(12), MAX_CLIP_VALUES, "clip values")?;
        if self.rows.len() != nk * nj {
            return Err(Error::Range("clip rows"));
        }
        if self.times.iter().chain(self.rows.iter().flatten()).any(|v| v.is_nan()) {
            return Err(Error::NaN);
        }
        if self.times[0] < 0.0 || self.times.windows(2).any(|w| w[1] <= w[0]) {
            return Err(Error::Order("clip times"));
        }
        Ok(())
    }

    /// body: joints u16, between u8, keys u32, times (keys x f32), rows (keys x joints x 12 f32)
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.u16(self.joints);
        w.u8(self.between as u8);
        w.u32(self.times.len() as u32);
        w.f32s(&self.times)?;
        for r in &self.rows {
            w.f32s(r)?;
        }
        object(CLIP, &w.b)
    }

    pub fn decode(b: &[u8]) -> Result<Clip, Error> {
        let (b, minor) = body(CLIP, b)?;
        let mut r = Reader::new(b);
        let joints = r.u16()?;
        let between = match r.u8()? {
            0 => Between::Step,
            1 => Between::Linear,
            _ => return Err(Error::Range("clip between")),
        };
        let nk = r.u32()? as usize;
        limit(nk.saturating_mul(joints as usize).saturating_mul(12), MAX_CLIP_VALUES, "clip values")?;
        let times = (0..nk).map(|_| r.f32()).collect::<Result<_, _>>()?;
        let rows = (0..nk * joints as usize).map(|_| r.f32s::<12>()).collect::<Result<_, _>>()?;
        r.end(minor)?;
        let c = Clip { joints, between, times, rows };
        c.check()?;
        Ok(c)
    }
}

/// a texture layer: RGBA8 (sRGB, straight alpha), rows from the top
#[derive(Clone, Debug, PartialEq)]
pub struct Texture {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl Texture {
    /// body: width u16, height u16, format u8 (0: RGBA8), width x height x 4 bytes
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.width == 0 || self.height == 0 || self.width > MAX_TEXTURE_SIDE || self.height > MAX_TEXTURE_SIDE {
            return Err(Error::Range("texture size"));
        }
        if self.rgba.len() != self.width as usize * self.height as usize * 4 {
            return Err(Error::Range("texture bytes"));
        }
        let mut w = Writer::default();
        w.u16(self.width);
        w.u16(self.height);
        w.u8(0);
        w.bytes(&self.rgba);
        object(TEXTURE, &w.b)
    }

    pub fn decode(b: &[u8]) -> Result<Texture, Error> {
        let (b, minor) = body(TEXTURE, b)?;
        let mut r = Reader::new(b);
        let (width, height) = (r.u16()?, r.u16()?);
        if width == 0 || height == 0 || width > MAX_TEXTURE_SIDE || height > MAX_TEXTURE_SIDE {
            return Err(Error::Range("texture size"));
        }
        if r.u8()? != 0 {
            return Err(Error::Range("texture format"));
        }
        let rgba = r.take(width as usize * height as usize * 4)?.to_vec();
        r.end(minor)?;
        Ok(Texture { width, height, rgba })
    }
}

/// how a surface is shaded (decision 0015: one renderer, the difference in the data)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shading {
    /// the vertex's colour is the final light (a low-poly game's own baked light)
    Baked = 0,
    /// the vertex's colour lit by the frame's light
    LitColour = 1,
    /// the texture layer times the vertex's colour, lit by the frame's light
    Textured = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alpha {
    /// drawn solid whatever the alpha
    Opaque = 0,
    /// blended by the vertex's alpha (times the texture's)
    Blend = 1,
    /// cut where the alpha is below 128
    Cutout = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Material {
    pub shading: Shading,
    pub alpha: Alpha,
    pub two_sided: bool,
}

impl Material {
    /// body: shading u8, alpha u8, sides u8 (1 or 2)
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        object(MATERIAL, &[self.shading as u8, self.alpha as u8, if self.two_sided { 2 } else { 1 }])
    }

    pub fn decode(b: &[u8]) -> Result<Material, Error> {
        let (b, minor) = body(MATERIAL, b)?;
        let mut r = Reader::new(b);
        let shading = match r.u8()? {
            0 => Shading::Baked,
            1 => Shading::LitColour,
            2 => Shading::Textured,
            _ => return Err(Error::Range("material shading")),
        };
        let alpha = match r.u8()? {
            0 => Alpha::Opaque,
            1 => Alpha::Blend,
            2 => Alpha::Cutout,
            _ => return Err(Error::Range("material alpha")),
        };
        let two_sided = match r.u8()? {
            1 => false,
            2 => true,
            _ => return Err(Error::Range("material sides")),
        };
        r.end(minor)?;
        Ok(Material { shading, alpha, two_sided })
    }
}
