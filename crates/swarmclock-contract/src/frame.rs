//! `scene/0.1`'s FRAME: the scene at one instant as a law says it, made ON THE VIEWER by the law the viewer runs and read by the viewer's
//! own drawing (skin, units, cameras, the one painter). It never crosses the wire: the causes do, and every viewer makes its own frames.
//!
//! The object (head ESFR, see [`crate::codec`]): the body is `t` (i64, microseconds on the moment's clock) then SECTIONS, each
//! `tag u8, length u32, body`, tags strictly ascending, each at most once. An empty list or an absent value is no section at all (one frame,
//! one encoding). A reader skips a tag it does not know only in an object of a newer minor.
//!
//! The scene's space: metres, x east, y up, z south (the painter's). Every list is in a canonical order the reader holds.
use crate::asset::Rows;
use crate::codec::{body, limit, object, Reader, Writer};
use crate::{Error, Name, SCENE_MINOR};

pub const FRAME: &[u8; 4] = b"ESFR";

pub const MAX_UNITS: usize = 1024;
pub const MAX_INSTANCES: usize = 1 << 16;
pub const MAX_PALETTE: usize = 256;
pub const MAX_PLACEMENTS: usize = 1 << 20;
pub const MAX_EFFECTS: usize = 1 << 16;
pub const MAX_TEXT: usize = 1024;
/// no instance, no subject
pub const NONE: u32 = u32::MAX;
/// an instance whose level is the mesh's own (each vertex's)
pub const OWN_LEVEL: u8 = 255;
/// every level drawn
pub const ALL_LEVELS: u8 = 255;

pub const TAG_UNITS: u8 = 1;
pub const TAG_INSTANCES: u8 = 2;
pub const TAG_LIGHT: u8 = 3;
pub const TAG_PLACEMENTS: u8 = 4;
pub const TAG_EFFECTS: u8 = 5;
pub const TAG_CAMERA: u8 = 6;
pub const TAG_CUT: u8 = 7;

/// a unit the frame stands on (a map square or any static piece the pack laid), by its index object's name, its origin in the scene
#[derive(Clone, Debug, PartialEq)]
pub struct UnitAt {
    pub index: Name,
    pub origin: [f32; 3],
}

/// how an instance's joints stand
#[derive(Clone, Debug, PartialEq)]
pub enum Pose {
    /// every joint the identity (and a rigid mesh)
    Rest,
    /// a CLIP object sampled at `time` seconds from its start (by [`crate::skin::sample`])
    Clip { clip: Name, time: f32 },
    /// the joints' transforms given whole (joint k is row k)
    Palette(Vec<Rows>),
}

/// one thing drawn: a mesh, posed, placed
#[derive(Clone, Debug, PartialEq)]
pub struct Instance {
    /// the law's own id for it, the same across frames while it is the same thing (strictly ascending in a frame)
    pub id: u32,
    /// 0 in 0.1
    pub flags: u8,
    /// the level it stands on (written into its vertices' level byte), or OWN_LEVEL
    pub level: u8,
    pub mesh: Name,
    /// mesh space (after its joints) to the scene
    pub transform: Rows,
    pub pose: Pose,
}

/// the one light rig (decision 0015): colours in 0..1, sRGB
#[derive(Clone, Debug, PartialEq)]
pub struct Light {
    pub sky: [f32; 3],
    pub ambient: [f32; 3],
    /// towards the sun, unit length
    pub sun_dir: [f32; 3],
    pub sun: [f32; 3],
    pub fog: [f32; 3],
    /// metres from the eye where the fog starts and where it is whole (0, 0: no fog)
    pub fog_near: f32,
    pub fog_far: f32,
}

/// a unit's placement shown or hidden at the instant, where it differs from the unit as laid (strictly ascending by (unit, placement))
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Placement {
    /// an index into the frame's units
    pub unit: u16,
    /// its cell's place in the unit's index << 16 | its place among that cell's placements
    pub placement: u32,
    pub shown: bool,
}

/// what an event is; a viewer draws or plays the kinds it knows and passes over the rest
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind(pub u16);
impl Kind {
    /// words over a thing (`text`), held while the event lasts
    pub const TEXT: Kind = Kind(0);
    /// a sound (`asset` names it; the sound's form is a later minor's: 0.1 viewers may pass over it)
    pub const SOUND: Kind = Kind(1);
    /// a hit on a thing (`param` its amount)
    pub const HIT: Kind = Kind(2);
    /// a mesh shown at `pos` while the event lasts (`asset` names the MESH; a spell, a splash)
    pub const MARK: Kind = Kind(3);
}

/// an effect event live at the instant: `at <= t < until` (strictly ascending by (at, id)); a viewer fires one the first frame it sees its id
#[derive(Clone, Debug, PartialEq)]
pub struct Effect {
    pub id: u32,
    pub kind: Kind,
    pub at: i64,
    pub until: i64,
    /// the instance it is on (its position then follows the instance's transform), or NONE
    pub on: u32,
    /// in the scene, or relative to `on`'s transform when it has one
    pub pos: [f32; 3],
    /// an asset it names, all zeros for none
    pub asset: Name,
    pub param: u32,
    /// UTF-8, at most MAX_TEXT bytes
    pub text: Vec<u8>,
}

/// the camera the law suggests (a viewer may take another): +y up
#[derive(Clone, Debug, PartialEq)]
pub struct Camera {
    pub eye: [f32; 3],
    pub target: [f32; 3],
    /// the vertical field of view, radians: whatever the frame's aspect (FIELD_VERTICAL), or at aspect 1 with the horizontal field held
    /// (FIELD_ACROSS: a lens measured across the frame's width, the vertical field narrowing as the frame widens)
    pub fov_y: f32,
    pub field: u8,
}

/// fov_y is the vertical field at every aspect
pub const FIELD_VERTICAL: u8 = 0;
/// fov_y is the vertical field at aspect 1, the horizontal field held: at aspect a the vertical field is 2 atan(tan(fov_y / 2) / a)
pub const FIELD_ACROSS: u8 = 1;

impl Camera {
    /// the vertical field for a frame of `aspect` (width / height)
    pub fn fov_y_at(&self, aspect: f32) -> f32 {
        if self.field == FIELD_ACROSS {
            2.0 * ((self.fov_y / 2.0).tan() / aspect).atan()
        } else {
            self.fov_y
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cut {
    /// the levels drawn are 0 .. levels - 1 (a roof lifted off); ALL_LEVELS draws every one
    pub levels: u8,
    /// the instance the cameras follow, or NONE
    pub subject: u32,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Frame {
    /// the instant, microseconds on the moment's clock (the host's ask, given back)
    pub t: i64,
    pub units: Vec<UnitAt>,
    pub instances: Vec<Instance>,
    pub light: Option<Light>,
    pub placements: Vec<Placement>,
    pub effects: Vec<Effect>,
    pub camera: Option<Camera>,
    pub cut: Option<Cut>,
}

fn section(w: &mut Writer, tag: u8, s: Writer) {
    w.u8(tag);
    w.u32(s.b.len() as u32);
    w.bytes(&s.b);
}

impl Frame {
    /// the lists put in their canonical order (a law may build them in any order, then call this once)
    pub fn sort(&mut self) {
        self.instances.sort_by_key(|i| i.id);
        self.placements.sort();
        self.effects.sort_by_key(|e| (e.at, e.id));
    }

    fn check(&self) -> Result<(), Error> {
        limit(self.units.len(), MAX_UNITS, "frame units")?;
        limit(self.instances.len(), MAX_INSTANCES, "frame instances")?;
        limit(self.placements.len(), MAX_PLACEMENTS, "frame placements")?;
        limit(self.effects.len(), MAX_EFFECTS, "frame effects")?;
        for (k, u) in self.units.iter().enumerate() {
            if self.units[..k].iter().any(|o| o.index == u.index) {
                return Err(Error::Order("frame units once each"));
            }
        }
        if self.instances.windows(2).any(|w| w[1].id <= w[0].id) {
            return Err(Error::Order("frame instances by id"));
        }
        for i in &self.instances {
            if i.id == NONE {
                return Err(Error::Range("instance id"));
            }
            if let Pose::Palette(p) = &i.pose {
                if p.is_empty() || p.len() > MAX_PALETTE {
                    return Err(Error::Range("instance palette"));
                }
            }
        }
        if self.placements.windows(2).any(|w| (w[1].unit, w[1].placement) <= (w[0].unit, w[0].placement)) {
            return Err(Error::Order("frame placements by (unit, placement)"));
        }
        if self.placements.iter().any(|p| p.unit as usize >= self.units.len()) {
            return Err(Error::Range("placement unit"));
        }
        if self.effects.windows(2).any(|w| (w[1].at, w[1].id) <= (w[0].at, w[0].id)) {
            return Err(Error::Order("frame effects by (at, id)"));
        }
        for e in &self.effects {
            if e.until < e.at || e.text.len() > MAX_TEXT || std::str::from_utf8(&e.text).is_err() {
                return Err(Error::Range("effect"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.i64(self.t);
        if !self.units.is_empty() {
            let mut s = Writer::default();
            s.u16(self.units.len() as u16);
            for u in &self.units {
                s.name(&u.index);
                s.f32s(&u.origin)?;
            }
            section(&mut w, TAG_UNITS, s);
        }
        if !self.instances.is_empty() {
            let mut s = Writer::default();
            s.u32(self.instances.len() as u32);
            for i in &self.instances {
                s.u32(i.id);
                s.u8(i.flags);
                s.u8(i.level);
                s.name(&i.mesh);
                s.f32s(&i.transform)?;
                match &i.pose {
                    Pose::Rest => s.u8(0),
                    Pose::Clip { clip, time } => {
                        s.u8(1);
                        s.name(clip);
                        s.f32(*time)?;
                    }
                    Pose::Palette(p) => {
                        s.u8(2);
                        s.u16(p.len() as u16);
                        for r in p {
                            s.f32s(r)?;
                        }
                    }
                }
            }
            section(&mut w, TAG_INSTANCES, s);
        }
        if let Some(l) = &self.light {
            let mut s = Writer::default();
            for v in [&l.sky, &l.ambient, &l.sun_dir, &l.sun, &l.fog] {
                s.f32s(v)?;
            }
            s.f32(l.fog_near)?;
            s.f32(l.fog_far)?;
            section(&mut w, TAG_LIGHT, s);
        }
        if !self.placements.is_empty() {
            let mut s = Writer::default();
            s.u32(self.placements.len() as u32);
            for p in &self.placements {
                s.u16(p.unit);
                s.u32(p.placement);
                s.u8(p.shown as u8);
            }
            section(&mut w, TAG_PLACEMENTS, s);
        }
        if !self.effects.is_empty() {
            let mut s = Writer::default();
            s.u32(self.effects.len() as u32);
            for e in &self.effects {
                s.u32(e.id);
                s.u16(e.kind.0);
                s.i64(e.at);
                s.i64(e.until);
                s.u32(e.on);
                s.f32s(&e.pos)?;
                s.name(&e.asset);
                s.u32(e.param);
                s.u16(e.text.len() as u16);
                s.bytes(&e.text);
            }
            section(&mut w, TAG_EFFECTS, s);
        }
        if let Some(c) = &self.camera {
            let mut s = Writer::default();
            s.f32s(&c.eye)?;
            s.f32s(&c.target)?;
            s.f32(c.fov_y)?;
            s.u8(c.field);
            section(&mut w, TAG_CAMERA, s);
        }
        if let Some(c) = &self.cut {
            let mut s = Writer::default();
            s.u8(c.levels);
            s.u32(c.subject);
            section(&mut w, TAG_CUT, s);
        }
        object(FRAME, &w.b)
    }

    /// the frame of these bytes; at this crate's minor the bytes must be the frame's one encoding (re-encoded and compared)
    pub fn decode(bytes: &[u8]) -> Result<Frame, Error> {
        let (b, minor) = body(FRAME, bytes)?;
        let mut r = Reader::new(b);
        let mut f = Frame { t: r.i64()?, ..Frame::default() };
        let mut last = 0u8;
        while r.left() > 0 {
            let tag = r.u8()?;
            if tag <= last {
                return Err(Error::Order("frame sections ascending, once each"));
            }
            last = tag;
            let len = r.u32()? as usize;
            let mut s = Reader::new(r.take(len)?);
            match tag {
                TAG_UNITS => {
                    let n = limit(s.u16()? as usize, MAX_UNITS, "frame units")?;
                    for _ in 0..n {
                        f.units.push(UnitAt { index: s.name()?, origin: s.f32s()? });
                    }
                }
                TAG_INSTANCES => {
                    let n = limit(s.u32()? as usize, MAX_INSTANCES, "frame instances")?;
                    for _ in 0..n {
                        let (id, flags, level, mesh, transform) = (s.u32()?, s.u8()?, s.u8()?, s.name()?, s.f32s::<12>()?);
                        let pose = match s.u8()? {
                            0 => Pose::Rest,
                            1 => Pose::Clip { clip: s.name()?, time: s.f32()? },
                            2 => {
                                let n = limit(s.u16()? as usize, MAX_PALETTE, "instance palette")?;
                                Pose::Palette((0..n).map(|_| s.f32s::<12>()).collect::<Result<_, _>>()?)
                            }
                            _ => return Err(Error::Range("instance pose")),
                        };
                        f.instances.push(Instance { id, flags, level, mesh, transform, pose });
                    }
                }
                TAG_LIGHT => {
                    f.light = Some(Light {
                        sky: s.f32s()?,
                        ambient: s.f32s()?,
                        sun_dir: s.f32s()?,
                        sun: s.f32s()?,
                        fog: s.f32s()?,
                        fog_near: s.f32()?,
                        fog_far: s.f32()?,
                    })
                }
                TAG_PLACEMENTS => {
                    let n = limit(s.u32()? as usize, MAX_PLACEMENTS, "frame placements")?;
                    for _ in 0..n {
                        let (unit, placement) = (s.u16()?, s.u32()?);
                        let shown = match s.u8()? {
                            0 => false,
                            1 => true,
                            _ => return Err(Error::Range("placement shown")),
                        };
                        f.placements.push(Placement { unit, placement, shown });
                    }
                }
                TAG_EFFECTS => {
                    let n = limit(s.u32()? as usize, MAX_EFFECTS, "frame effects")?;
                    for _ in 0..n {
                        let (id, kind, at, until, on, pos, asset, param) =
                            (s.u32()?, Kind(s.u16()?), s.i64()?, s.i64()?, s.u32()?, s.f32s()?, s.name()?, s.u32()?);
                        let nt = limit(s.u16()? as usize, MAX_TEXT, "effect text")?;
                        let text = s.take(nt)?.to_vec();
                        f.effects.push(Effect { id, kind, at, until, on, pos, asset, param, text });
                    }
                }
                TAG_CAMERA => {
                    let (eye, target, fov_y) = (s.f32s()?, s.f32s()?, s.f32()?);
                    let field = match s.u8()? {
                        v @ (FIELD_VERTICAL | FIELD_ACROSS) => v,
                        _ => return Err(Error::Range("camera field")),
                    };
                    f.camera = Some(Camera { eye, target, fov_y, field })
                }
                TAG_CUT => f.cut = Some(Cut { levels: s.u8()?, subject: s.u32()? }),
                _ if minor > SCENE_MINOR => continue,
                _ => return Err(Error::Range("frame section tag")),
            }
            s.end(minor)?;
        }
        f.check()?;
        if minor == SCENE_MINOR && f.encode()? != bytes {
            return Err(Error::Order("not the frame's one encoding (an empty section, a flag)"));
        }
        Ok(f)
    }
}
