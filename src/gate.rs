//! What stands between a caller, an agent or a script, and a host: the guards
//! and the word of the user.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use crate::audit::{self, Record, shorten};
use crate::config::{Loaded, Target};
use crate::error::{Error, Result};
use crate::guards::GuardCheck;

/// Approvals remembered at most. Past that, the user is asked again.
const MAX_APPROVED: usize = 512;
/// What a question shows of a long script.
const SHOWN: usize = 4096;

#[derive(Default)]
pub struct Gate {
    approved: Mutex<HashMap<String, Instant>>,
}

/// What the user has to agree to before a command runs.
#[derive(Debug)]
pub struct Question {
    /// The same for the same command: the answer may come with a second call.
    pub key: String,
    pub text: String,
    rule: String,
    loaded: Arc<Loaded>,
    target: Target,
    command: String,
}

impl Question {
    pub fn refused(&self) -> Error {
        self.turned_down("the user said no. Do not look for another way to do it, ask them")
    }

    /// For a client that cannot show a question.
    pub fn unanswered(&self) -> Error {
        self.turned_down(
            "it needs a yes from the user, and this client has no way to ask them. \
             Tell them the command, so that they run it themselves or change \
             the `confirm` guards in hosts.toml",
        )
    }

    fn turned_down(&self, why: &str) -> Error {
        blocked(&self.loaded, &self.target, &self.command, &self.rule, why)
    }
}

/// Refuses a command, and writes it down.
fn blocked(loaded: &Loaded, target: &Target, command: &str, rule: &str, why: &str) -> Error {
    let e = Error::blocked(rule, why);
    let record = Record {
        user: target.user.as_deref(),
        cmd: command,
        error: Some(&e),
        ..Record::default()
    };
    audit::write(&loaded.config.defaults, &target.host, "exec", record);
    e
}

impl Gate {
    /// Refuses a command, lets it go (`None`), or says what to ask first.
    /// Nothing has reached the host yet.
    pub fn check(
        &self,
        loaded: &Arc<Loaded>,
        target: &Target,
        command: &str,
    ) -> Result<Option<Question>> {
        let rule = match loaded.guards.for_host(&target.host).check(command) {
            GuardCheck::Allow => return Ok(None),
            GuardCheck::Confirm { pattern_name } => pattern_name,
            GuardCheck::Deny {
                pattern_name,
                pattern,
            } => {
                let why = format!("it matches `{pattern}`");
                return Err(blocked(loaded, target, command, &pattern_name, &why));
            }
        };
        let who = target.name();
        let key = key_for(&[&who, command]);
        let ttl = loaded.config.defaults.confirm_ttl.0;
        let mut approved = self.approved.lock().unwrap_or_else(PoisonError::into_inner);
        approved.retain(|_, at| at.elapsed() < ttl);
        if approved.contains_key(&key) {
            return Ok(None);
        }
        let text = format!(
            "Run this on {who}? It matches the guard '{rule}'.\n\n{}\n\n\
             Answer \"yes\" to run it.",
            shorten(command, SHOWN)
        );
        Ok(Some(Question {
            key,
            text,
            rule,
            loaded: Arc::clone(loaded),
            target: target.clone(),
            command: command.to_string(),
        }))
    }

    /// The same command on the same host needs no other yes for a while. Only
    /// what the user answered comes here: a flag in the call would let a model
    /// answer in their place.
    pub fn approve(&self, question: &Question) {
        let mut approved = self.approved.lock().unwrap_or_else(PoisonError::into_inner);
        if approved.len() < MAX_APPROVED {
            approved.insert(question.key.clone(), Instant::now());
        }
    }
}

/// FNV-1a: the standard hasher may change from one build to the next, and
/// this key makes a round trip through the client.
fn key_for(parts: &[&str]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |byte: u8| hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    for part in parts {
        part.bytes().for_each(&mut mix);
        mix(0);
    }
    format!("confirm-{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::guards::GuardCache;

    fn loaded(ttl: &str) -> Arc<Loaded> {
        let config: Config = toml::from_str(&format!(
            "[defaults]\naudit_log = false\nconfirm_ttl = \"{ttl}\"\n\
             [host.web]\naddr = \"web\"\nuser = \"root\"\nauth = \"agent\"\n"
        ))
        .unwrap();
        let guards = GuardCache::build(&config).unwrap();
        Arc::new(Loaded { config, guards })
    }

    fn web() -> Target {
        Target {
            host: "web".into(),
            user: None,
        }
    }

    #[test]
    fn a_yes_holds_for_that_command_only() {
        let (gate, loaded) = (Gate::default(), loaded("5m"));
        let ask = |cmd: &str| gate.check(&loaded, &web(), cmd).unwrap();
        assert!(ask("uptime").is_none());
        let question = ask("systemctl stop nginx").unwrap();
        assert!(question.text.contains("systemctl stop nginx"));
        gate.approve(&question);
        assert!(ask("systemctl stop nginx").is_none());
        assert!(ask("systemctl stop sshd").is_some());
    }

    #[test]
    fn without_a_window_every_run_asks() {
        let (gate, loaded) = (Gate::default(), loaded("0s"));
        let ask = || gate.check(&loaded, &web(), "reboot").unwrap();
        gate.approve(&ask().unwrap());
        assert!(ask().is_some());
    }

    #[test]
    fn a_denied_command_names_its_guard() {
        let e = Gate::default()
            .check(&loaded("5m"), &web(), "rm -rf /")
            .unwrap_err();
        assert!(e.text.starts_with("blocked by guard '"), "{e}");
    }

    #[test]
    fn keys_do_not_mix_their_parts() {
        assert_eq!(key_for(&["web", "ls"]), key_for(&["web", "ls"]));
        assert_ne!(key_for(&["ab", "c"]), key_for(&["a", "bc"]));
    }
}
