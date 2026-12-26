//! Operations that check their input and read the result back.
//!
//! The endpoint wrappers in [`crate::api`] send what they are given. UGOS
//! often answers success and changes nothing, or deletes more than the caller
//! thought, so `ugos-cli` and `ugos-mcp` both go through these instead: the
//! same checks, the same read-back, the same refusals.

/// Return a refusal with a formatted message.
macro_rules! refuse {
    ($($arg:tt)*) => {
        return Err($crate::error::UgosError::Refused(format!($($arg)*)))
    };
}

pub mod access;
pub mod certificate;
pub mod dockerimages;
pub mod dockerimport;
pub mod dockernet;
pub mod dockernetcheck;
pub mod dockerstream;
pub mod dockerterm;
pub mod dockerupdates;
pub mod dockerview;
pub mod doctor;
pub mod fileserver;
pub mod hw;
pub mod logcenter;
pub mod net;
pub mod otp;
pub mod policy;
pub mod recycle;
pub mod san;
pub mod shares;
pub mod telemetry;
pub mod update;
pub mod users;
pub mod versions;

#[cfg(test)]
mod service_tests;

/// Bound guarded reports while the request holds the ownership lock.
/// Direct clients keep their existing transport timeout.
#[derive(Clone, Copy, Default)]
struct ReportBudget(Option<tokio::time::Instant>);

impl ReportBudget {
    fn guarded() -> Self {
        Self(Some(
            tokio::time::Instant::now() + std::time::Duration::from_secs(6),
        ))
    }

    async fn read<T>(
        self,
        work: impl Future<Output = crate::error::Result<T>>,
    ) -> crate::error::Result<T> {
        let Some(end) = self.0 else { return work.await };
        let now = tokio::time::Instant::now();
        let timeout = || crate::error::UgosError::Refused("report read timed out".into());
        if now >= end {
            return Err(timeout());
        }
        let deadline = end.min(now + std::time::Duration::from_secs(1));
        tokio::time::timeout_at(deadline, work)
            .await
            .map_err(|_| timeout())?
    }
}

#[cfg(test)]
mod budget_tests {
    use super::ReportBudget;
    use tokio::time::{Duration, Instant};

    #[tokio::test]
    async fn a_slow_read_does_not_discard_prior_results_or_start_overdue_work() {
        let budget = ReportBudget(Some(Instant::now() + Duration::from_millis(50)));
        let first = budget.read(async { Ok(1) }).await;
        assert!(budget.read::<()>(std::future::pending()).await.is_err());
        assert!(budget.read(async { Ok(2) }).await.is_err());
        assert_eq!(first.ok(), Some(1));
    }
}
