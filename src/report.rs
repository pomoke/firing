use std::{collections::HashMap, fs::read_to_string, time::Duration};

use crate::{
    args::Args,
    ebpf::{Event, Trigger},
    tabular::{Element, Table},
};

const DEFAULT_FREQUENCY: u32 = 9;
const DEFAULT_DURATION_SECS: u32 = 15;
const DEFAULT_TOPK: usize = 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricKind {
    Cpu,
    MajorFault,
    MinorFault,
}

impl MetricKind {
    pub fn event(self) -> Event {
        match self {
            Self::Cpu => Event::Clock,
            Self::MajorFault => Event::Majflt,
            Self::MinorFault => Event::Minflt,
        }
    }

    fn count_header(self) -> &'static str {
        match self {
            Self::Cpu => "Count",
            Self::MajorFault => "~MAJFLT",
            Self::MinorFault => "~MINFLT",
        }
    }

    fn rate_header(self) -> &'static str {
        match self {
            Self::Cpu => "~%CPU",
            Self::MajorFault | Self::MinorFault => "~MB/s",
        }
    }
}

#[derive(Debug)]
pub struct RunConfig {
    pub duration: Duration,
    pub interactive: bool,
    pub report: ReportOptions,
    pub trigger: Trigger,
}

impl TryFrom<Args> for RunConfig {
    type Error = anyhow::Error;

    fn try_from(args: Args) -> Result<Self, Self::Error> {
        if args.freq.is_some() && args.period.is_some() {
            anyhow::bail!("cannot set --freq and --period together.");
        }
        if args.majflt && args.minflt {
            anyhow::bail!("cannot set --majflt and --minflt together.");
        }

        let kind = if args.majflt {
            MetricKind::MajorFault
        } else if args.minflt {
            MetricKind::MinorFault
        } else {
            MetricKind::Cpu
        };
        let trigger = match args.period {
            Some(period) => Trigger::Count(period),
            None => Trigger::Freq(args.freq.unwrap_or(DEFAULT_FREQUENCY)),
        };
        // This may be inaccurate. 
        // TODO: use delta of percpu pid=0 count instead.
        let cpu_events_per_second = match &trigger {
            Trigger::Count(period) => Duration::from_secs(1).as_nanos() as f64 / *period as f64,
            Trigger::Freq(freq) => f64::from(*freq),
        };

        Ok(Self {
            duration: Duration::from_secs(args.duration.unwrap_or(DEFAULT_DURATION_SECS) as u64),
            interactive: args.interactive,
            report: ReportOptions {
                kind,
                topk: args.topk.unwrap_or(DEFAULT_TOPK as u32) as usize,
                numeral: args.numeral,
                cpu_events_per_second,
            },
            trigger,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ReportOptions {
    kind: MetricKind,
    topk: usize,
    numeral: bool,
    cpu_events_per_second: f64,
}

impl ReportOptions {
    pub fn event(&self) -> Event {
        self.kind.event()
    }

    pub fn format(&self, counts: &[(u32, u32)], scale: u64, elapsed: Duration) -> String {
        let mut counts: Vec<_> = counts
            .iter()
            .map(|(pid, count)| (*pid, u64::from(*count).saturating_mul(scale)))
            .collect();
        counts.sort_unstable_by(|a, b| b.1.cmp(&a.1));

        let elapsed_secs = elapsed.as_secs_f64();
        let mut table = Table::new([
            ("PID".to_owned(), 6),
            (self.kind.count_header().to_owned(), 6),
            (self.kind.rate_header().to_owned(), 6),
            ("Comm".to_owned(), 10),
        ]);

        for &(pid, count) in counts.iter().take(self.topk) {
            let rate = match self.kind {
                MetricKind::Cpu if elapsed_secs > 0.0 && self.cpu_events_per_second > 0.0 => {
                    count as f64 / (self.cpu_events_per_second * elapsed_secs) * 100.0
                }
                MetricKind::Cpu => 0.0,
                MetricKind::MajorFault | MetricKind::MinorFault if elapsed_secs > 0.0 => {
                    count as f64 / 256.0 / elapsed_secs
                }
                MetricKind::MajorFault | MetricKind::MinorFault => 0.0,
            };

            table.push([
                Element::String(pid.to_string()),
                Element::String(count.to_string()),
                Element::Float(rate),
                Element::Lazy(Box::new(move || proc_comm(pid).unwrap_or_default())),
            ]);
        }

        table.format(self.numeral.then_some(3))
    }
}

pub fn snapshot_delta(previous: &[(u32, u32)], current: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let previous: HashMap<_, _> = previous.iter().copied().collect();

    current
        .iter()
        .map(|&(pid, count)| {
            let count = match previous.get(&pid) {
                Some(previous) => count.checked_sub(*previous).unwrap_or(count),
                None => count,
            };
            (pid, count)
        })
        .collect()
}

fn proc_comm(pid: u32) -> Option<String> {
    let path = format!("/proc/{pid}/comm");
    read_to_string(path).ok().map(|comm| comm.trim().to_owned())
}
