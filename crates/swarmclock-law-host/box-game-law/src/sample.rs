//! The box-game's invented sample: its two tables and 33 seconds of rows (every number made up here). The host's proofs and the proof kit
//! read them; the module never carries them.
use swarmclock_contract::{name, Name};

/// an invented asset name
pub fn invented(word: &str) -> Name {
    name(word.as_bytes())
}

fn record(body: u32, n: Name) -> Vec<u8> {
    let mut r = body.to_le_bytes().to_vec();
    r.extend_from_slice(&n);
    r
}

/// table 0 `bodies`: bodies 1 and 2 to invented mesh names, body 1 again (a later record wins), then body 3 (the one a live stream's
/// batch needs: bytes BODY3_AT.. come as the `needs` of the batch where body 3 is first seen)
pub fn bodies() -> Vec<u8> {
    [record(1, invented("mesh: a red box")), record(2, invented("mesh: a tall box")), record(1, invented("mesh: a red box, worn")), record(3, invented("mesh: a flat box"))].concat()
}
pub const BODY3_AT: usize = 108;

/// table 1 `clips`: body 2 bobs
pub fn clips() -> Vec<u8> {
    record(2, invented("clip: a box bobbing"))
}

/// one row in the recorder's form (mccr-ndjson/1): its kind, its seconds, the recording player, its payload
fn row(t_us: i64, ty: &str, payload: &str) -> String {
    format!("{{\"type\":\"{ty}\",\"elapsed_s\":{:.6},\"user_id\":\"rider\",\"payload\":{{{payload}}}}}", t_us as f64 / 1e6)
}

/// the invented rows of a 33-second box-game session, one JSON line each in the recorder's form (mccr-ndjson/1), ascending in time
pub fn rows() -> Vec<u8> {
    let mut s = String::new();
    s.push_str("{\"type\":\"mccr.header\",\"game\":\"box-game\",\"actors\":[{\"id\":\"rider\",\"color\":\"#e8863a\"}],\"spatial\":{\"cell_m\":1.0}}\n");
    s.push_str(&(row(0, "mccr.capture_start", "\"scope\":\"session\"") + "\n"));
    s.push_str(&(row(0, "player.subject", "\"id\":1") + "\n"));
    s.push_str(&(row(0, "world.weather", "\"sky\":\"clear\"") + "\n"));
    let mut events: Vec<(i64, String)> = Vec::new();
    // box 1 walks a square of 8 m, a key a tick (600 ms); box 2 comes at 5 s and goes east; box 3 (body 3) comes at 20 s
    for k in 0..55i64 {
        let t = k * 600_000;
        let side = (k / 8) % 4;
        let u = (k % 8) as f32;
        let (x, z) = match side {
            0 => (u, 0.0),
            1 => (8.0, u),
            2 => (8.0 - u, 8.0),
            _ => (0.0, 8.0 - u),
        };
        events.push((t, row(t, "box-game.at", &format!("\"id\":1,\"body\":1,\"x\":{x:.3},\"z\":{z:.3}"))));
        if t >= 5_000_000 {
            let x = -3.0 + 0.25 * (k as f32);
            events.push((t + 100_000, row(t + 100_000, "box-game.at", &format!("\"id\":2,\"body\":2,\"x\":{x:.3},\"z\":-2.500"))));
        }
        if t >= 20_000_000 {
            let z = 12.0 - 0.5 * ((k - 33) as f32);
            events.push((t + 300_000, row(t + 300_000, "box-game.at", &format!("\"id\":7,\"body\":3,\"x\":4.000,\"z\":{z:.3}"))));
        }
    }
    events.push((3_200_000, row(3_200_000, "box-game.say", "\"id\":1,\"text\":\"hello box\"")));
    events.push((12_000_000, row(12_000_000, "player.subject", "\"id\":2")));
    events.push((12_500_000, row(12_500_000, "box-game.say", "\"id\":2,\"text\":\"over here\"")));
    events.push((24_000_000, row(24_000_000, "player.subject", "\"id\":7")));
    events.sort_by_key(|e| e.0);
    for (_, l) in events {
        s.push_str(&l);
        s.push('\n');
    }
    s.push_str(&(row(33_000_000, "mccr.capture_end", "\"reason\":\"stopped\"") + "\n"));
    s.into_bytes()
}
