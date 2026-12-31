//! Time of each refusal at the real password cost. Run in release with
//! `--nocapture`: the four medians should be within noise of each other.
use auth_gate::*;
use std::{sync::Arc, time::Instant};

#[test]
fn refusals_take_the_same_time() {
    let g = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .peer_trust(PeerTrust::Real)
        .signals(Arc::new(NoSignals))
        .build()
        .unwrap();
    let pw = "correct horse battery staple";
    for who in ["wrong@x.io", "wait@x.io"] {
        g.create_account(who, pw, Standing::Active, &[]).unwrap();
    }
    let id =
        |n: u32| Presented::new().peer(std::net::Ipv4Addr::from(0x0a00_0001 + (n << 8)).into());
    for i in 0..25 {
        let _ = g.sign_in("wait@x.io", "guess", &id(i));
        let _ = g.sign_in("nowait@x.io", "guess", &id(i));
    }
    let mut out = [vec![], vec![], vec![], vec![]];
    // Fewer than 20 each, so the unpressed ones stay unpressed.
    for r in 0..18u32 {
        for (k, who) in ["wrong@x.io", "nobody@x.io", "wait@x.io", "nowait@x.io"]
            .iter()
            .enumerate()
        {
            let t = Instant::now();
            let _ = g.sign_in(who, "guess", &id(1000 + r));
            out[k].push(t.elapsed().as_micros());
        }
    }
    for (o, n) in out.iter_mut().zip([
        "wrong password",
        "no account",
        "refused, account",
        "refused, no account",
    ]) {
        o.sort_unstable();
        println!("{n}: median {} us, {} to {}", o[9], o[1], o[16]);
    }
}
