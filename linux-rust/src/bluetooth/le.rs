use crate::bluetooth::aacp::BatteryStatus;
use crate::devices::enums::{DeviceData, DeviceInformation, DeviceType};
use crate::ui::tray::MyTray;
use crate::utils::{ah, get_devices_path, get_preferences_path};
use aes::Aes128;
use aes::cipher::Array;
use aes::cipher::{BlockCipherDecrypt, KeyInit};
use bluer::monitor::{Monitor, MonitorEvent, Pattern};
use bluer::{Address, Session};
use futures::StreamExt;
use hex;
use log::{debug, info, warn};
use serde_json;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

pub(super) static DEVICES_CHANGED: Notify = Notify::const_new();
const RETRY_DELAY: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

fn decrypt(key: &[u8; 16], data: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(&Array::from(*key));
    let mut block = Array::from(*data);
    cipher.decrypt_block(&mut block);
    block.into()
}

fn verify_rpa(addr: &str, irk: &[u8; 16]) -> bool {
    let rpa: Vec<u8> = addr
        .split(':')
        .map(|s| u8::from_str_radix(s, 16).unwrap())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if rpa.len() != 6 {
        return false;
    }
    let prand_slice = &rpa[3..6];
    let prand: [u8; 3] = prand_slice.try_into().unwrap();
    let hash_slice = &rpa[0..3];
    let hash: [u8; 3] = hash_slice.try_into().unwrap();
    let computed_hash = ah(irk, &prand);
    debug!(
        "Verifying RPA: addr={}, hash={:?}, computed_hash={:?}",
        addr, hash, computed_hash
    );
    hash == computed_hash
}

// Each paired device has its own gate, even when multiple LE addresses
// advertise it. The guard drops on every exit, including task cancellation.
#[derive(Clone, Default)]
struct Reconnect {
    next_attempt: Arc<Mutex<Option<Instant>>>,
}

impl Reconnect {
    fn schedule(
        &self,
        attempt: impl Future<Output = std::io::Result<Option<std::process::ExitStatus>>>
        + Send
        + 'static,
    ) -> Option<JoinHandle<()>> {
        let mut guard = self.next_attempt.clone().try_lock_owned().ok()?;
        if guard.is_some_and(|next| Instant::now() < next) {
            return None;
        }
        Some(tokio::spawn(async move {
            match timeout(CONNECT_TIMEOUT, attempt).await {
                Ok(Ok(None)) => return,
                Ok(Ok(Some(status))) if status.success() => info!("Reconnected AirPods"),
                Ok(Ok(Some(status))) => warn!("AirPods reconnect failed: {}", status),
                Ok(Err(err)) => warn!("Could not run bluetoothctl: {}", err),
                Err(_) => warn!("AirPods reconnect timed out"),
            }
            *guard = Some(Instant::now() + RETRY_DELAY);
        }))
    }

    fn request(&self, device: &bluer::Device) {
        let device = device.clone();
        self.schedule(async move {
            let mac = device.address().to_string();
            let preferences: HashMap<String, HashMap<String, bool>> =
                tokio::fs::read(get_preferences_path())
                    .await
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                    .unwrap_or_default();
            let enabled = preferences
                .get(&mac)
                .and_then(|prefs| prefs.get("autoConnect"))
                .copied()
                .unwrap_or(true);
            if !enabled || device.is_connected().await.unwrap_or(false) {
                return Ok(None);
            }
            info!("Attempting to reconnect AirPods");
            let output = tokio::process::Command::new("bluetoothctl")
                .args(["connect", &mac])
                .kill_on_drop(true)
                .output()
                .await?;
            Ok(Some(output.status))
        });
    }
}

fn match_device(
    addr: Address,
    devices: &HashMap<String, DeviceData>,
) -> Option<(Address, [u8; 16])> {
    devices.iter().find_map(|(mac, device)| {
        if device.type_ != DeviceType::AirPods {
            return None;
        }
        let DeviceInformation::AirPods(info) = device.information.as_ref()? else {
            return None;
        };
        let irk = hex::decode(&info.le_keys.irk).ok()?.try_into().ok()?;
        if !verify_rpa(&addr.to_string(), &irk) {
            return None;
        }
        let key = hex::decode(&info.le_keys.enc_key).ok()?.try_into().ok()?;
        Some((mac.parse().ok()?, key))
    })
}

async fn load_devices() -> Option<HashMap<String, DeviceData>> {
    let bytes = tokio::fs::read(get_devices_path()).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub async fn start_le_monitor(tray_handle: Option<ksni::Handle<MyTray>>) -> bluer::Result<()> {
    let session = Session::new().await?;
    let adapter = session.default_adapter().await?;
    adapter.set_powered(true).await?;

    let mut devices = load_devices().await.unwrap_or_default();
    let mut reconnects = HashMap::<Address, Reconnect>::new();
    let mut nearby = HashMap::<Address, Option<JoinHandle<()>>>::new();

    let pattern = Pattern {
        data_type: 0xFF, // Manufacturer specific data
        start_position: 0,
        content: vec![0x4C, 0x00], // Apple manufacturer ID (76) in LE
    };

    let mm = adapter.monitor().await?;
    let mut monitor_handle = mm
        .register(Monitor {
            monitor_type: bluer::monitor::Type::OrPatterns,
            rssi_low_threshold: None,
            rssi_high_threshold: None,
            rssi_low_timeout: None,
            rssi_high_timeout: None,
            rssi_sampling_period: None,
            patterns: Some(vec![pattern]),
            ..Default::default()
        })
        .await?;

    debug!("Started LE monitor");

    loop {
        let addresses = tokio::select! {
            event = monitor_handle.next() => match event {
                Some(MonitorEvent::DeviceFound(id)) => {
                    if let Some(Some(task)) = nearby.get(&id.device)
                        && !task.is_finished()
                    {
                        continue;
                    }
                    vec![id.device]
                }
                Some(MonitorEvent::DeviceLost(id)) => {
                    if let Some(Some(task)) = nearby.remove(&id.device) {
                        task.abort();
                    }
                    continue;
                }
                Some(_) => continue,
                None => break,
            },
            _ = DEVICES_CHANGED.notified() => {
                // A device may already be in range when its first keys arrive.
                let Some(updated) = load_devices().await else { continue };
                devices = updated;
                nearby.keys().copied().collect()
            }
        };
        for addr in addresses {
            let listener = nearby.entry(addr).or_default();
            if let Some(task) = listener.take() {
                task.abort();
            }
            let Some((mac, key)) = match_device(addr, &devices) else {
                continue;
            };
            let dev = adapter.device(addr)?;
            let paired = adapter.device(mac)?;
            let reconnect = reconnects.entry(mac).or_default().clone();
            let tray_handle_clone = tray_handle.clone();
            *listener = Some(tokio::spawn(async move {
                let Ok(events) = dev.events().await else {
                    debug!("LE device no longer available");
                    return;
                };
                // Subscribe first, then handle the advertisement that triggered
                // DeviceFound even if its manufacturer data never changes.
                let current = dev.manufacturer_data().await.ok().flatten();
                let updates = events.filter_map(|ev| async move {
                    match ev {
                        bluer::DeviceEvent::PropertyChanged(
                            bluer::DeviceProperty::ManufacturerData(data),
                        ) => Some(data),
                        _ => None,
                    }
                });
                let packets = futures::stream::iter(current).chain(updates);
                tokio::pin!(packets);
                while let Some(data) = packets.next().await {
                    let Some(apple_data) = data.get(&76).filter(|data| data.len() > 20) else {
                        continue;
                    };
                    if apple_data[10] == 0 {
                        reconnect.request(&paired);
                    }
                    let last_16 = apple_data[apple_data.len() - 16..].try_into().unwrap();
                    let decrypted = decrypt(&key, &last_16);
                    let status = apple_data[5] as usize;
                    let primary_left = (status >> 5) & 0x01 == 1;
                    let this_in_case = (status >> 6) & 0x01 == 1;
                    let xor_factor = primary_left ^ this_in_case;
                    let is_left_in_ear = if xor_factor {
                        (status & 0x02) != 0
                    } else {
                        (status & 0x08) != 0
                    };
                    let is_right_in_ear = if xor_factor {
                        (status & 0x08) != 0
                    } else {
                        (status & 0x02) != 0
                    };
                    let is_flipped = !primary_left;

                    let left_byte_index = if is_flipped { 2 } else { 1 };
                    let right_byte_index = if is_flipped { 1 } else { 2 };

                    let left_byte = decrypted[left_byte_index] as i32;
                    let right_byte = decrypted[right_byte_index] as i32;
                    let case_byte = decrypted[3] as i32;

                    let (left_battery, left_charging) = if left_byte == 0xff {
                        (0, false)
                    } else {
                        (left_byte & 0x7F, (left_byte & 0x80) != 0)
                    };
                    let (right_battery, right_charging) = if right_byte == 0xff {
                        (0, false)
                    } else {
                        (right_byte & 0x7F, (right_byte & 0x80) != 0)
                    };
                    let (case_battery, case_charging) = if case_byte == 0xff {
                        (0, false)
                    } else {
                        (case_byte & 0x7F, (case_byte & 0x80) != 0)
                    };

                    if let Some(handle) = &tray_handle_clone {
                        handle
                            .update(|tray: &mut MyTray| {
                                tray.battery_l = if left_byte == 0xff {
                                    None
                                } else {
                                    Some(left_battery as u8)
                                };
                                tray.battery_l_status = if left_byte == 0xff {
                                    Some(BatteryStatus::Disconnected)
                                } else if left_charging {
                                    Some(BatteryStatus::Charging)
                                } else {
                                    Some(BatteryStatus::NotCharging)
                                };
                                tray.battery_r = if right_byte == 0xff {
                                    None
                                } else {
                                    Some(right_battery as u8)
                                };
                                tray.battery_r_status = if right_byte == 0xff {
                                    Some(BatteryStatus::Disconnected)
                                } else if right_charging {
                                    Some(BatteryStatus::Charging)
                                } else {
                                    Some(BatteryStatus::NotCharging)
                                };
                                tray.battery_c = if case_byte == 0xff {
                                    None
                                } else {
                                    Some(case_battery as u8)
                                };
                                tray.battery_c_status = if case_byte == 0xff {
                                    Some(BatteryStatus::Disconnected)
                                } else if case_charging {
                                    Some(BatteryStatus::Charging)
                                } else {
                                    Some(BatteryStatus::NotCharging)
                                };
                            })
                            .await;
                    }

                    debug!(
                        "Battery status: Left: {}, Right: {}, Case: {}, InEar: L:{} R:{}",
                        if left_byte == 0xff {
                            "disconnected".to_string()
                        } else {
                            format!("{}% (charging: {})", left_battery, left_charging)
                        },
                        if right_byte == 0xff {
                            "disconnected".to_string()
                        } else {
                            format!("{}% (charging: {})", right_battery, right_charging)
                        },
                        if case_byte == 0xff {
                            "disconnected".to_string()
                        } else {
                            format!("{}% (charging: {})", case_battery, case_charging)
                        },
                        is_left_in_ear,
                        is_right_in_ear
                    );
                }
            }));
        }
    }
    for task in nearby.into_values().flatten() {
        task.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn failed_attempts_allow_retry_after_cooldown() {
        let reconnect = Reconnect::default();
        for outcome in [
            Ok(Some(ExitStatus::from_raw(1 << 8))),
            Err(std::io::ErrorKind::NotFound.into()),
            Ok(Some(ExitStatus::from_raw(0))),
        ] {
            let attempt = reconnect.schedule(async move { outcome }).unwrap();
            assert!(reconnect.clone().schedule(async { Ok(None) }).is_none());
            attempt.await.unwrap();
            assert!(reconnect.schedule(async { Ok(None) }).is_none());
            advance(RETRY_DELAY).await;
        }
        reconnect
            .schedule(async { Ok(None) })
            .unwrap()
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_attempt_does_not_block_other_devices_or_future_attempts() {
        let reconnect = Reconnect::default();
        let stalled = reconnect.schedule(std::future::pending()).unwrap();
        Reconnect::default()
            .schedule(async { Ok(None) })
            .unwrap()
            .await
            .unwrap();
        assert!(!stalled.is_finished());
        assert!(reconnect.schedule(async { Ok(None) }).is_none());
        stalled.await.unwrap();
        advance(RETRY_DELAY).await;
        let cancelled = reconnect.schedule(std::future::pending()).unwrap();
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        reconnect
            .schedule(async { Ok(None) })
            .unwrap()
            .await
            .unwrap();
    }
}
