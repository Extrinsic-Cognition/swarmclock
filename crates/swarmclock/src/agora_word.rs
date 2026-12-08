//! its agora-loop row: "latent code that would post lane names", `swarmclockd --agora-url`). Every pulse the daemon sends to a public
//! Swarmbook Agora (`/space-router/v1/polis-wish`) passes here first. A text that names a lane, a seat or a home folder is held whole,
//! never trimmed and sent: the same family `publish-swarmbook-board.py` refuses before a bucket (INTERNAL_LANE_RE, INTERNAL_SEAT_RE),
//! said once in Rust so the daemon needs no regex crate. Pure, std only: a scan of the text's bytes, nothing at rest.

/// Why a pulse was held, or `Ok(())` when a stranger may read it.
pub fn agora_may_hear(text: &str) -> Result<(), &'static str> {
    let lower = text.to_ascii_lowercase();
    let b = lower.as_bytes();
    for (i, _) in lower.char_indices() {
        let at_word = i == 0 || !is_word(b[i - 1]);
        if at_word && names_a_lane(&b[i..]) {
            return Err("names a lane");
        }
        if at_word && names_a_seat(&b[i..]) {
            return Err("names a seat");
        }
        if names_a_home(&b[i..]) {
            return Err("names a home folder");
        }
    }
    Ok(())
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `lane/<name>`, `cloud/<name>`, `wish/<name>` or `refs/heads/<name>`: a branch of the house.
fn names_a_lane(s: &[u8]) -> bool {
    ["lane/", "cloud/", "wish/", "refs/heads/"].iter().any(|p| {
        s.starts_with(p.as_bytes())
            && s.get(p.len()).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    })
}

/// `agy-`, `aiolos-`, `claude-`, `codex-` or `kimi-` then four hex digits or more, ending at a word's end: a seat's id (`aiolos-`: a Canvas runtime
/// agent's seat, its task's first eight hex, A-CANVAS-AGENT-HAS-ITS-SEAT-LANDING.md).
fn names_a_seat(s: &[u8]) -> bool {
    ["agy-", "aiolos-", "claude-", "codex-", "kimi-"].iter().any(|p| {
        if !s.starts_with(p.as_bytes()) {
            return false;
        }
        let rest = &s[p.len()..];
        let n = rest.iter().take_while(|c| c.is_ascii_hexdigit()).count();
        n >= 4 && rest.get(n).is_none_or(|c| !is_word(*c))
    })
}

/// `/users/<name>` or `/home/<name>`: a builder's home path.
fn names_a_home(s: &[u8]) -> bool {
    ["/users/", "/home/"].iter().any(|p| s.starts_with(p.as_bytes()) && s.get(p.len()).is_some_and(|c| is_word(*c)))
}

#[cfg(test)]
mod tests {
    use super::agora_may_hear;

    #[test]
    fn the_daemons_own_pulses_pass() {
        for t in [
            "RATUM STARK checkpoint sealed · PoH #412 · root 3fa9c01b2e… ← 77d0aa1e90… · 4 PQ voters",
            "Live colony cause · LANDED (0123456789) · PoH #9 · root 0011223344…",
            "P2P ML-DSA-87 cause · PoH #3 · 12 entries · root abcdef0123…",
            "Trustless 3-peer PQ WOTS+-128 RATUM sealed · PoH #7 · root 0a0b0c0d0e… ← 1a1b1c1d1e… · L1 height #5",
            "a planet without lanes; the claude family of models; codex-light is a word",
        ] {
            assert_eq!(agora_may_hear(t), Ok(()), "{t}");
        }
    }

    #[test]
    fn a_lane_is_held() {
        for t in [
            "P2P ML-DSA-87 cause · PoH #3 · root ab… · LANDED lane/a-made-up-lane",
            "Merge LANE/Another-Made-Up-Lane",
            "cloud/a-made-up-branch brought in",
            "wish/a-made-up-wish opened",
            "refs/heads/green moved",
        ] {
            assert_eq!(agora_may_hear(t), Err("names a lane"), "{t}");
        }
    }

    #[test]
    fn a_seat_is_held() {
        for t in ["handed by claude-0000abcd", "agy-deadbeef: refused", "(codex-1234abcd)", "KIMI-ABCD done", "spent by aiolos-0a1b2c3d"] {
            assert_eq!(agora_may_hear(t), Err("names a seat"), "{t}");
        }
    }

    #[test]
    fn a_home_folder_is_held() {
        for t in ["read /Users/someone/code-ec/house/x.rs", "at /home/builder/.cargo"] {
            assert_eq!(agora_may_hear(t), Err("names a home folder"), "{t}");
        }
    }

    #[test]
    fn a_word_inside_another_is_not_a_name() {
        // "airplane/x" holds "lane/" inside a word; "myclaude-abcd" holds a seat's shape inside a word: neither is a name.
        assert_eq!(agora_may_hear("airplane/route and myclaude-abcd"), Ok(()));
        // three hex digits are not a seat's id, nor a lane with nothing after the slash
        assert_eq!(agora_may_hear("agy-abc and lane/ alone"), Ok(()));
        // the harness by its name is no seat: only its seat's hex is
        assert_eq!(agora_may_hear("the aiolos-harness answered"), Ok(()));
    }

    #[test]
    fn utf8_around_a_name_does_not_break_the_scan() {
        assert_eq!(agora_may_hear("· ← … lane/x"), Err("names a lane"));
        assert_eq!(agora_may_hear("é·claude-0000"), Err("names a seat"));
    }
}
