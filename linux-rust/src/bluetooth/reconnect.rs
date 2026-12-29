//! An LE advertisement can precede a usable classic Bluetooth connection
//! by several seconds when the case opens.
use bluer::Device;
use log::{debug, info};
use std::io;
use std::process::ExitStatus;
use std::time::Duration;
use tokio::time::{sleep, timeout};

const SETTLE: Duration = Duration::from_secs(2);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

fn case_delay(status: u8) -> Duration {
    // Same two ear bits as the LE battery listener, independent of which
    // side is primary. Don't require a second advertisement to make progress.
    if status & 0x0a == 0 {
        SETTLE
    } else {
        Duration::ZERO
    }
}

// Only retry a link that appeared to succeed and then dropped during setup.
// Keep the original in-flight guard until the second attempt completes.
pub(super) async fn connect(device: &Device, status: u8) -> io::Result<Option<ExitStatus>> {
    sleep(case_delay(status)).await;
    let mac = device.address().to_string();
    connect_checked(
        || async { device.is_connected().await.map_err(io::Error::other) },
        || async {
            info!("Attempting to reconnect AirPods");
            let output = timeout(
                ATTEMPT_TIMEOUT,
                tokio::process::Command::new("bluetoothctl")
                    .args(["connect", &mac])
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
            Ok(output.status)
        },
        SETTLE,
    )
    .await
}

async fn connect_checked<
    C: Future<Output = io::Result<bool>>,
    A: Future<Output = io::Result<ExitStatus>>,
>(
    mut connected: impl FnMut() -> C,
    mut attempt: impl FnMut() -> A,
    settle: Duration,
) -> io::Result<Option<ExitStatus>> {
    if connected().await? {
        return Ok(None);
    }
    let status = attempt().await?;
    if !status.success() {
        return Ok(Some(status));
    }
    sleep(settle).await;
    if connected().await? {
        return Ok(Some(status));
    }
    debug!("Early AirPods connection dropped, retrying after case opening");
    sleep(settle).await;
    if connected().await? {
        return Ok(None);
    }
    attempt().await.map(Some)
}

// Connected can arrive before service discovery and even before the AirPods
// UUID is published. Do not initialize the control channel on a transient link.
pub(crate) async fn ready(device: &Device) -> bool {
    let target = uuid::Uuid::from_u128(0x74ec2172_0bad_4d01_8f77_997b2be0722a);
    let check = async {
        loop {
            if !device.is_connected().await? {
                return Ok(false);
            }
            if device.is_services_resolved().await? {
                return Ok(device
                    .uuids()
                    .await?
                    .is_some_and(|ids| ids.contains(&target)));
            }
            sleep(Duration::from_millis(200)).await;
        }
    };
    matches!(
        timeout(Duration::from_secs(10), check).await,
        Ok(Ok::<_, bluer::Error>(true))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn only_delay_advertisements_without_a_worn_bud() {
        assert_eq!(case_delay(0x40), SETTLE);
        assert_eq!(case_delay(0x02), Duration::ZERO);
        assert_eq!(case_delay(0x08), Duration::ZERO);
        assert_eq!(case_delay(0x0a), Duration::ZERO);
    }

    #[tokio::test]
    async fn retries_a_transient_success_without_another_advertisement() {
        let mut attempts = 0;
        let result = connect_checked(
            || std::future::ready(Ok(false)),
            || {
                attempts += 1;
                std::future::ready(Ok(ExitStatus::from_raw(0)))
            },
            Duration::ZERO,
        )
        .await
        .unwrap();
        assert_eq!(attempts, 2);
        assert!(result.unwrap().success());
    }

    #[tokio::test]
    async fn a_stable_or_independently_restored_link_skips_the_retry() {
        for (samples, expected) in [
            (vec![true], 0),
            (vec![false, true], 1),
            (vec![false, false, true], 1),
        ] {
            let mut samples = samples.into_iter();
            let mut attempts = 0;
            connect_checked(
                || std::future::ready(Ok(samples.next().unwrap())),
                || {
                    attempts += 1;
                    std::future::ready(Ok(ExitStatus::from_raw(0)))
                },
                Duration::ZERO,
            )
            .await
            .unwrap();
            assert_eq!(attempts, expected);
        }
    }
}
