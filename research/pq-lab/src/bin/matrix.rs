//! Prints the compromise matrix: every construction under every scenario.
//!
//! Cell legend, a letter when the attack succeeds and "." when it fails:
//!   1 2 3 4  the payload of handshake message 1 to 4 read by a passive
//!            recorder (blank when the pattern has fewer messages); the
//!            initiator's card, its identity, is in message 3, or in
//!            message 1 for hybridIK
//!   T        transport frames read by a passive recorder
//!   R        an active attacker passes as the responder
//!   L        an active attacker posing as the responder reads the
//!            initiator's card, even if the handshake then fails
//!   I        an active attacker passes as the initiator
//!   F        an attacker forges a card in the victim's identity

use pq_lab::scenario::{self, Outcome};

fn cell(o: &Outcome) -> String {
    let mut s = String::new();
    for i in 0..4 {
        s.push(match o.passive.payloads.get(i) {
            Some(true) => char::from(b'1' + i as u8),
            Some(false) => '.',
            None => ' ',
        });
    }
    s.push(if o.passive.frames { 'T' } else { '.' });
    s.push(' ');
    s.push(if o.as_responder { 'R' } else { '.' });
    s.push(if o.card_to_active { 'L' } else { '.' });
    s.push(if o.as_initiator { 'I' } else { '.' });
    s.push(if o.forge { 'F' } else { '.' });
    s
}

fn main() {
    let scenarios = scenario::scenarios();
    println!("Compromise matrix (pq-lab). Legend in src/bin/matrix.rs.");
    println!();
    for c in scenario::constructions() {
        println!("{}  [{}]", c.label, c.protocol.name());
        for s in &scenarios {
            // Each cell is run three times with fresh keys; they must agree.
            let first = scenario::run(&c, s);
            for _ in 0..2 {
                assert_eq!(scenario::run(&c, s), first, "{} / {}", c.label, s.name);
            }
            println!("    {:<26} {}", s.name, cell(&first));
        }
        println!();
    }
}
