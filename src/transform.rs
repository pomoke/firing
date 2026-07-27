use std::{borrow::Cow, marker::PhantomData, time::Duration};

use anyhow::anyhow;
use procfs::process::{MMapPath::Path, Process};

use crate::ebpf::ProcessIpKey;

pub trait KeyResolver {
    type Key;
    type Target;

    fn resolve(&self, key: Self::Key) -> anyhow::Result<Self::Target>;
    fn title(&self) -> &str {
        ""
    }
}

pub trait Scaler {
    fn title(&self) -> &str;

    /// Scale one count using context computed from the complete input set.
    fn scale(&self, count: u64, context: &ScaleContext) -> f64;
}

/// Shared inputs for scaling one reporting interval.
///
/// `total_count` must be computed from the complete input set before sorting
/// or applying a top-k limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScaleContext {
    total_count: u64,
    elapsed: Duration,
}

impl ScaleContext {
    pub fn new(total_count: u64, elapsed: Duration) -> Self {
        Self {
            total_count,
            elapsed,
        }
    }

    pub fn from_counts(counts: &[u64], elapsed: Duration) -> Self {
        let total_count = counts.iter().copied().fold(0_u64, u64::saturating_add);
        Self::new(total_count, elapsed)
    }

    pub fn total_count(&self) -> u64 {
        self.total_count
    }

    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }
}

#[derive(Clone, Debug)]
pub struct TotalPercentageResolver {
    title: Cow<'static, str>,
}

impl TotalPercentageResolver {
    pub fn new(title: impl Into<Cow<'static, str>>) -> Self {
        Self {
            title: title.into(),
        }
    }
}

impl Scaler for TotalPercentageResolver {
    fn title(&self) -> &str {
        &self.title
    }

    fn scale(&self, count: u64, context: &ScaleContext) -> f64 {
        if context.total_count == 0 {
            return 0.0;
        }

        count as f64 / context.total_count as f64 * 100.0
    }
}

#[derive(Clone, Debug)]
pub struct ExpectedRatePercentageResolver {
    title: Cow<'static, str>,
    events_per_second: f64,
}

impl ExpectedRatePercentageResolver {
    pub fn new(
        title: impl Into<Cow<'static, str>>,
        events_per_second: f64,
    ) -> anyhow::Result<Self> {
        if !events_per_second.is_finite() || events_per_second <= 0.0 {
            anyhow::bail!("events per second must be finite and greater than zero");
        }

        Ok(Self {
            title: title.into(),
            events_per_second,
        })
    }
}

impl Scaler for ExpectedRatePercentageResolver {
    fn title(&self) -> &str {
        &self.title
    }

    fn scale(&self, count: u64, context: &ScaleContext) -> f64 {
        let elapsed_secs = context.elapsed.as_secs_f64();
        if elapsed_secs == 0.0 {
            return 0.0;
        }

        count as f64 / (self.events_per_second * elapsed_secs) * 100.0
    }
}

#[derive(Clone, Debug)]
pub struct PerSecondRateResolver {
    title: Cow<'static, str>,
    events_per_unit: f64,
}

impl PerSecondRateResolver {
    pub fn new(title: impl Into<Cow<'static, str>>, events_per_unit: f64) -> anyhow::Result<Self> {
        if !events_per_unit.is_finite() || events_per_unit <= 0.0 {
            anyhow::bail!("events per unit must be finite and greater than zero");
        }

        Ok(Self {
            title: title.into(),
            events_per_unit,
        })
    }
}

impl Scaler for PerSecondRateResolver {
    fn title(&self) -> &str {
        &self.title
    }

    fn scale(&self, count: u64, context: &ScaleContext) -> f64 {
        let elapsed_secs = context.elapsed.as_secs_f64();
        if elapsed_secs == 0.0 {
            return 0.0;
        }

        count as f64 / self.events_per_unit / elapsed_secs
    }
}

#[derive(Clone, Debug)]
pub struct IdentityResolver<T> {
    _phantom: PhantomData<T>,
}

impl<T> Default for IdentityResolver<T> {
    fn default() -> Self {
        Self {
            _phantom: PhantomData,
        }
    }
}

impl<T> KeyResolver for IdentityResolver<T> {
    type Key = T;
    type Target = T;

    fn resolve(&self, key: Self::Key) -> anyhow::Result<Self::Target> {
        Ok(key)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessCommResolver;

impl KeyResolver for ProcessCommResolver {
    type Key = u32;
    type Target = String;

    fn resolve(&self, pid: Self::Key) -> anyhow::Result<Self::Target> {
        let pid = i32::try_from(pid).map_err(|_| anyhow!("PID does not fit in i32: {pid}"))?;
        Ok(Process::new(pid)?.stat()?.comm)
    }
    fn title(&self) -> &str {
        "COMM"
    }
}

#[derive(Clone, Debug)]
pub struct DsoResolver;

impl KeyResolver for DsoResolver {
    type Key = ProcessIpKey;
    type Target = String;

    fn resolve(&self, key: Self::Key) -> anyhow::Result<Self::Target> {
        let pid = key.pid;
        let ip = key.ip;
        let proc = Process::new(pid as i32)?;
        let maps = proc.maps()?;
        let dso = maps
            .iter()
            .filter(|&map| map.address.0 >= ip && map.address.1 <= ip)
            .next()
            .map(|x| &x.pathname)
            .ok_or_else(|| anyhow!("failed to extract name"))?;

        match dso {
            Path(path) => path
                .to_str()
                .map(|x| x.to_owned())
                .ok_or_else(|| anyhow!("invalid name in utf8")),
            _ => {
                anyhow::bail!("not a path")
            }
        }
    }

    fn title(&self) -> &str {
        "DSO"
    }
}
