//! Opt-in timings for one hooked decision, kept on the calling thread.
use std::cell::RefCell;
use std::time::Instant;

#[derive(Default)]
struct Profile {
    enabled: bool,
    phases: Vec<(&'static str, u128)>,
    notes: Vec<String>,
}

thread_local! {
    static PROFILE: RefCell<Profile> = RefCell::new(Profile::default());
}

pub(crate) fn enable(hooked: bool) {
    PROFILE.with(|profile| {
        *profile.borrow_mut() = Profile {
            enabled: hooked && crate::run::env_flag("STOOP_DEBUG"),
            ..Profile::default()
        };
    });
}

pub(crate) fn enabled() -> bool {
    PROFILE.with(|profile| profile.borrow().enabled)
}

pub(crate) fn start() -> Option<Instant> {
    PROFILE.with(|profile| profile.borrow().enabled.then(Instant::now))
}

pub(crate) fn record(phase: &'static str, start: Option<Instant>) {
    if let Some(start) = start {
        let micros = start.elapsed().as_micros();
        PROFILE.with(|profile| {
            let mut profile = profile.borrow_mut();
            if profile.enabled {
                profile.phases.push((phase, micros));
            }
        });
    }
}

pub(crate) fn note(note: String) {
    PROFILE.with(|profile| {
        let mut profile = profile.borrow_mut();
        if profile.enabled {
            profile.notes.push(note);
        }
    });
}

pub(crate) fn print() {
    PROFILE.with(|profile| {
        let profile = std::mem::take(&mut *profile.borrow_mut());
        if profile.enabled {
            for (phase, micros) in profile.phases {
                eprintln!("stoop: time: {phase} {micros} us");
            }
            for note in profile.notes {
                eprintln!("stoop: debug: {note}");
            }
        }
    });
}
