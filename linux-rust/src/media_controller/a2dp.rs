use super::{AACPManager, EarDetectionStatus, pulse_connect};
use crate::bluetooth::aacp::ControlCommandIdentifiers;
use libpulse_binding::callbacks::ListResult;
use libpulse_binding::operation::State;
use log::{debug, warn};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;
use tokio::task::spawn_blocking;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

const AUDIO_SINK: Uuid = Uuid::from_u128(0x0000110b_0000_1000_8000_00805f9b34fb);
const POLL: Duration = Duration::from_millis(500);

#[derive(Debug, PartialEq)]
enum Output {
    Missing,
    Unavailable,
    OtherProfile,
    Off(u32, Option<String>),
    Starting(u32),
    Ready(u32),
}

#[derive(Debug, PartialEq)]
enum Action {
    Wait,
    Select(u32, String),
    Reconnect { reset: bool },
    Stop,
}

#[derive(Default)]
struct Recovery {
    selected: bool,
    reconnected: bool,
    misses: u8,
}

impl Recovery {
    fn next(&mut self, output: Output) -> Action {
        match output {
            // Never interrupt a call or change an already working codec.
            Output::OtherProfile | Output::Unavailable => return Action::Stop,
            Output::Ready(_) => {
                self.misses = 0;
                return Action::Wait;
            }
            Output::Off(index, Some(profile)) if !self.selected => {
                self.selected = true;
                self.misses = 0;
                return Action::Select(index, profile);
            }
            _ => {}
        }

        // Card discovery and sink creation are asynchronous. Give both time
        // to settle before cycling the stereo profile, at most once.
        self.misses += 1;
        if self.misses < 6 {
            return Action::Wait;
        }
        if self.reconnected {
            warn!("AirPods stereo output unavailable after profile recovery");
            return Action::Stop;
        }
        self.reconnected = true;
        self.selected = false;
        self.misses = 0;
        Action::Reconnect {
            reset: output != Output::Missing,
        }
    }
}

async fn wanted(manager: &AACPManager) -> bool {
    let state = manager.state.lock().await;
    // Some models do not send ownership reports. An explicit handoff,
    // however, must take precedence over a pending recovery.
    let handed_off = state.control_command_status_list.iter().any(|status| {
        status.identifier == ControlCommandIdentifiers::OwnsConnection
            && status.value.first() == Some(&0)
    });
    !handed_off
        && state
            .sender
            .as_ref()
            .is_some_and(|sender| !sender.is_closed())
        && state
            .ear_detection_status
            .contains(&EarDetectionStatus::InEar)
}

pub(super) async fn recover(device: bluer::Device, manager: AACPManager) {
    let mac = device.address().to_string();
    let mut recovery = Recovery::default();
    // An accepted profile change may still fall back to off when the
    // transport is acquired. Only watch during the initial settling window.
    for _ in 0..40 {
        if !wanted(&manager).await {
            return;
        }
        let address = mac.clone();
        let Ok(output) = spawn_blocking(move || output_for(&address)).await else {
            return;
        };
        debug!("AirPods playback output: {output:?}");
        match recovery.next(output) {
            Action::Stop => return,
            Action::Wait => {}
            Action::Select(index, name) => {
                if !wanted(&manager).await {
                    return;
                }
                if !spawn_blocking(move || set_profile(index, &name))
                    .await
                    .unwrap_or(false)
                {
                    debug!("A2DP selection failed, waiting for the audio card");
                }
            }
            Action::Reconnect { reset } => {
                if !wanted(&manager).await || !device.is_connected().await.unwrap_or(false) {
                    return;
                }
                debug!("Recovering the AirPods stereo transport");
                // DisconnectProfile may fail if the profile already went away.
                // Leave the Bluetooth link and every other profile intact.
                if reset {
                    let _ = timeout(
                        Duration::from_secs(5),
                        device.disconnect_profile(&AUDIO_SINK),
                    )
                    .await;
                    sleep(Duration::from_secs(1)).await;
                }
                if !wanted(&manager).await || !device.is_connected().await.unwrap_or(false) {
                    return;
                }
                match timeout(Duration::from_secs(8), device.connect_profile(&AUDIO_SINK)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => warn!("A2DP reconnect failed: {e}"),
                    Err(_) => warn!("A2DP reconnect timed out"),
                }
            }
        }
        sleep(POLL).await;
    }
}

pub(super) async fn deactivate(mac: String) {
    let _ = spawn_blocking(move || {
        if let Output::Ready(index) | Output::Starting(index) = output_for(&mac)
            && !set_profile(index, "off")
        {
            warn!("Could not deactivate the AirPods stereo profile");
        }
    })
    .await;
}

fn preferred(profiles: &[&str]) -> Option<String> {
    ["a2dp-sink-sbc_xq", "a2dp-sink-sbc", "a2dp-sink"]
        .into_iter()
        .find(|name| profiles.contains(name))
        .or_else(|| {
            profiles
                .iter()
                .copied()
                .find(|name| name.starts_with("a2dp-sink-"))
        })
        .map(str::to_owned)
}

// Resolve the current card on every check. PipeWire can recreate it with
// a different index while BlueZ still reports the device as connected.
fn output_for(mac: &str) -> Output {
    let Some((mut mainloop, context)) = pulse_connect() else {
        return Output::Unavailable;
    };
    let introspector = context.introspect();
    let result = Rc::new(RefCell::new(Output::Missing));
    let output = result.clone();
    let mac = mac.to_owned();
    let op = introspector.get_card_info_list(move |item| {
        let ListResult::Item(card) = item else { return };
        if !["api.bluez5.address", "device.string"].iter().any(|key| {
            card.proplist
                .get_str(key)
                .is_some_and(|s| s.eq_ignore_ascii_case(&mac))
        }) {
            return;
        }
        let active = card.active_profile.as_ref().and_then(|p| p.name.as_deref());
        *output.borrow_mut() = match active {
            None | Some("off") => {
                let names: Vec<_> = card
                    .profiles
                    .iter()
                    .filter(|p| p.available)
                    .filter_map(|p| p.name.as_deref())
                    .collect();
                Output::Off(card.index, preferred(&names))
            }
            Some(name) if name.starts_with("a2dp-sink") => Output::Starting(card.index),
            _ => Output::OtherProfile,
        };
    });
    while op.get_state() == State::Running {
        mainloop.iterate(true);
    }
    let output = result.replace(Output::Missing);
    let Output::Starting(index) = output else {
        return output;
    };
    let found = Rc::new(Cell::new(false));
    let has_sink = found.clone();
    let op = introspector.get_sink_info_list(move |item| {
        if let ListResult::Item(sink) = item
            && sink.card == Some(index)
        {
            has_sink.set(true);
        }
    });
    while op.get_state() == State::Running {
        mainloop.iterate(true);
    }
    if found.get() {
        Output::Ready(index)
    } else {
        output
    }
}

fn set_profile(index: u32, name: &str) -> bool {
    let Some((mut mainloop, context)) = pulse_connect() else {
        return false;
    };
    let result = Rc::new(Cell::new(false));
    let completed = result.clone();
    let op = context.introspect().set_card_profile_by_index(
        index,
        name,
        Some(Box::new(move |success| completed.set(success))),
    );
    while op.get_state() == State::Running {
        mainloop.iterate(true);
    }
    result.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn off(index: u32) -> Output {
        Output::Off(index, Some("a2dp-sink".into()))
    }

    #[test]
    fn waits_for_card_then_uses_its_current_index() {
        let mut recovery = Recovery::default();
        for _ in 0..4 {
            assert_eq!(recovery.next(Output::Missing), Action::Wait);
        }
        assert_eq!(
            recovery.next(off(42)),
            Action::Select(42, "a2dp-sink".into())
        );
        assert_eq!(recovery.next(Output::Starting(42)), Action::Wait);
        for _ in 0..20 {
            assert_eq!(recovery.next(Output::Ready(42)), Action::Wait);
        }
    }

    #[test]
    fn retries_once_when_a_profile_falls_back_to_off_after_acceptance() {
        let mut recovery = Recovery::default();
        assert!(matches!(recovery.next(off(1)), Action::Select(1, _)));
        assert_eq!(recovery.next(Output::Ready(1)), Action::Wait);
        for _ in 0..5 {
            assert_eq!(recovery.next(off(1)), Action::Wait);
        }
        assert_eq!(recovery.next(off(1)), Action::Reconnect { reset: true });
        assert!(matches!(recovery.next(off(2)), Action::Select(2, _)));
        for _ in 0..5 {
            assert_eq!(recovery.next(Output::Starting(2)), Action::Wait);
        }
        assert_eq!(recovery.next(Output::Starting(2)), Action::Stop);
    }

    #[test]
    fn missing_sink_triggers_recovery_but_absent_card_needs_no_disconnect() {
        for (make_output, reset) in [(Output::Starting(1), true), (Output::Missing, false)] {
            let mut recovery = Recovery::default();
            for _ in 0..5 {
                assert_eq!(recovery.next(Output::Missing), Action::Wait);
            }
            assert_eq!(recovery.next(make_output), Action::Reconnect { reset });
        }
    }

    #[test]
    fn leaves_calls_and_unavailable_sound_servers_alone() {
        let mut recovery = Recovery::default();
        assert_eq!(recovery.next(Output::OtherProfile), Action::Stop);
        assert_eq!(recovery.next(Output::Unavailable), Action::Stop);
        assert_eq!(preferred(&["headset-head-unit"]), None);
        assert_eq!(
            preferred(&["a2dp-sink", "a2dp-sink-sbc_xq"]).as_deref(),
            Some("a2dp-sink-sbc_xq")
        );
    }

    #[tokio::test]
    async fn recovery_requires_a_live_session_and_at_least_one_worn_bud() {
        let manager = AACPManager::new();
        let (sender, _rx) = tokio::sync::mpsc::channel(1);
        manager.state.lock().await.sender = Some(sender);
        assert!(!wanted(&manager).await);
        manager.state.lock().await.ear_detection_status =
            vec![EarDetectionStatus::InEar, EarDetectionStatus::InCase];
        assert!(wanted(&manager).await);
        let mut state = manager.state.lock().await;
        state
            .control_command_status_list
            .push(crate::bluetooth::aacp::ControlCommandStatus {
                identifier: ControlCommandIdentifiers::OwnsConnection,
                value: vec![0],
            });
        drop(state);
        assert!(!wanted(&manager).await);
        manager
            .state
            .lock()
            .await
            .control_command_status_list
            .clear();
        manager.state.lock().await.sender = None;
        assert!(!wanted(&manager).await);
    }
}
