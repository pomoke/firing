use std::{
    env,
    io::{IsTerminal, stdout},
    time::Duration,
};

use anyhow::Result;

use crate::{
    args::Args,
    ebpf::{self, Metric},
    proc_comm,
    tabular::{Element, Table},
};

pub struct Tui {
    interval: u32,
    metric: Box<dyn Metric>,
}

impl Tui {
    pub fn run(&mut self, args: Args) -> Result<()> {
        // Most tty/ptys are connected to some ANSI-compatible console.
        let is_term = stdout().is_terminal() && env::var("TERM").as_deref() != Ok("dumb");
        let mut stdout = std::io::stdout().lock();
        if args.freq.is_some() && args.period.is_some() {
            anyhow::bail!("cannot set --freq and --period together.");
        }
        let freq = args.freq.unwrap_or(9) as u32;
        let duration = args.duration.unwrap_or(15) as u32;
        let kth = args.topk.unwrap_or(10) as usize;
        let pf = args.majflt || args.minflt;
        let trigger = if let Some(period) = args.period {
            &ebpf::Trigger::Count(period)
        } else {
            &ebpf::Trigger::Freq(freq)
        };

        self.metric.launch()?;

        let scale = self.metric.scale() as u32;
        loop {
            std::thread::sleep(Duration::from_secs(self.interval as u64));
            let mut counts = self.metric.read()?;
            counts
                .iter_mut()
                .for_each(|(_, count)| *count = *count * scale);

            counts.sort_by(|a, b| (b.1).cmp(&a.1));
            let mut table = Table::new([
                ("PID".to_owned(), 6),
                (
                    if args.minflt {
                        "~MINFLT"
                    } else if args.majflt {
                        "~MAJFLT"
                    } else {
                        "Count"
                    }
                    .to_owned(),
                    6,
                ),
                ((if pf { "~MB/s" } else { "~%CPU" }).to_owned(), 6),
                ("Comm".to_owned(), 10),
            ]);

            for (pid, count) in counts.iter().take(kth) {
                //let comm = proc_comm(*pid);
                let pid = *pid;
                table.push([
                    Element::String(pid.to_string()),
                    Element::String(count.to_string()),
                    Element::Float(if !pf {
                        *count as f64 / counts.iter().map(|x| x.1).sum::<u32>() as f64 * 100.
                    } else {
                        *count as f64 / 256. / duration as f64
                    }),
                    Element::Lazy(Box::new(move || {
                        proc_comm(pid).unwrap_or_else(|| "".to_owned())
                    })),
                ]);
            }
            println!(
                "{}",
                table.format(if args.numeral { Some(3) } else { None })
            );
        }

        Ok(())
    }

    pub fn new(metric: Box<dyn Metric>, interval: u32) -> Self {
        Self {
            metric,
            interval
        }
    }
}
