use std::{cmp::Ordering, collections::HashMap, time::Duration};

use crate::{
    args::Args,
    ebpf::{Event, Trigger},
    tabular::{Element, Table},
    transform::{
        DisplayResolver, ExpectedRatePercentageResolver, KeyResolver, PerSecondRateResolver,
        ProcessCommResolver, ScaleContext, Scaler, TotalPercentageResolver,
    },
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
}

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
        let topk = args.topk.unwrap_or(DEFAULT_TOPK as u32) as usize;
        let report = ReportOptions::new(kind, &trigger, topk, args.numeral)?;

        Ok(Self {
            duration: Duration::from_secs(args.duration.unwrap_or(DEFAULT_DURATION_SECS) as u64),
            interactive: args.interactive,
            report,
            trigger,
        })
    }
}

struct ReportRow {
    key: u32,
    count: u64,
}

type ProcessKeyResolver = dyn KeyResolver<Key = u32>;
type RowSorter = fn(&ReportRow, &ReportRow) -> Ordering;

static PID_RESOLVER: DisplayResolver<u32> = DisplayResolver::new("PID");
static PROCESS_COMM_RESOLVER: ProcessCommResolver = ProcessCommResolver;

pub struct ReportOptions {
    kind: MetricKind,
    topk: usize,
    numeral: bool,
    count_title: &'static str,
    key_resolver: &'static ProcessKeyResolver,
    label_resolver: &'static ProcessKeyResolver,
    scaler: Box<dyn Scaler>,
    sorter: RowSorter,
}

impl ReportOptions {
    fn new(
        kind: MetricKind,
        trigger: &Trigger,
        topk: usize,
        numeral: bool,
    ) -> anyhow::Result<Self> {
        let (count_title, scaler): (&'static str, Box<dyn Scaler>) = match (kind, trigger) {
            (MetricKind::Cpu, Trigger::Freq(freq)) => (
                "Count",
                Box::new(ExpectedRatePercentageResolver::new(
                    "~%CPU",
                    f64::from(*freq),
                )?),
            ),
            (MetricKind::Cpu, Trigger::Count(_)) => {
                ("Count", Box::new(TotalPercentageResolver::new("Event%")))
            }
            (MetricKind::MajorFault | MetricKind::MinorFault, Trigger::Freq(_)) => {
                ("Samples", Box::new(TotalPercentageResolver::new("Sample%")))
            }
            (MetricKind::MajorFault, Trigger::Count(_)) => (
                "~MAJFLT",
                Box::new(PerSecondRateResolver::new("~MB/s", 256.0)?),
            ),
            (MetricKind::MinorFault, Trigger::Count(_)) => (
                "~MINFLT",
                Box::new(PerSecondRateResolver::new("~MB/s", 256.0)?),
            ),
        };

        Ok(Self {
            kind,
            topk,
            numeral,
            count_title,
            key_resolver: &PID_RESOLVER,
            label_resolver: &PROCESS_COMM_RESOLVER,
            scaler,
            sorter: sort_by_count_descending,
        })
    }

    pub fn event(&self) -> Event {
        self.kind.event()
    }

    pub fn format(&self, counts: &[(u32, u32)], scale: u64, elapsed: Duration) -> String {
        let mut rows: Vec<_> = counts
            .iter()
            .map(|(key, count)| ReportRow {
                key: *key,
                count: u64::from(*count).saturating_mul(scale),
            })
            .collect();
        rows.sort_unstable_by(self.sorter);

        let total_count = rows
            .iter()
            .map(|row| row.count)
            .fold(0_u64, u64::saturating_add);
        let context = ScaleContext::new(total_count, elapsed);
        let mut table = Table::new([
            (self.key_resolver.title().to_owned(), 6),
            (self.count_title.to_owned(), 6),
            (self.scaler.title().to_owned(), 6),
            (self.label_resolver.title().to_owned(), 10),
        ]);

        for row in rows.iter().take(self.topk) {
            let key = self.key_resolver.resolve(row.key).unwrap_or_default();
            let label = if self.numeral {
                String::new()
            } else {
                self.label_resolver.resolve(row.key).unwrap_or_default()
            };
            let scaled = self.scaler.scale(row.count, &context);

            table.push([
                Element::String(key),
                Element::String(row.count.to_string()),
                Element::Float(scaled),
                Element::String(label),
            ]);
        }

        table.format(self.numeral.then_some(3))
    }
}

fn sort_by_count_descending(left: &ReportRow, right: &ReportRow) -> Ordering {
    right
        .count
        .cmp(&left.count)
        .then_with(|| left.key.cmp(&right.key))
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
