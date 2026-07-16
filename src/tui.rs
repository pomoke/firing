use std::{
    env,
    io::{IsTerminal, Write, stdout},
    time::Duration,
};

use anyhow::Result;

use crate::{
    ebpf::Metric,
    report::{ReportOptions, snapshot_delta},
};

pub struct Tui {
    interval: Duration,
    metric: Box<dyn Metric>,
    report: ReportOptions,
}

impl Tui {
    pub fn run(&mut self) -> Result<()> {
        // Most tty/ptys are connected to some ANSI-compatible console.
        let is_term = stdout().is_terminal() && env::var("TERM").as_deref() != Ok("dumb");
        let mut stdout = std::io::stdout().lock();
        self.metric.launch()?;
        let scale = self.metric.scale();
        let mut previous = Vec::new();

        loop {
            std::thread::sleep(self.interval);
            let current = self.metric.read()?;
            let counts = snapshot_delta(&previous, &current);
            previous = current;
            let output = self.report.format(&counts, scale, self.interval);

            if is_term {
                write!(stdout, "\x1b[2J\x1b[H")?;
            }
            write!(stdout, "{output}")?;
            stdout.flush()?;
        }
    }

    pub fn new(metric: Box<dyn Metric>, interval: Duration, report: ReportOptions) -> Self {
        Self {
            metric,
            interval,
            report,
        }
    }
}
