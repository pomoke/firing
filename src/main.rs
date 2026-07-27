mod args;
mod ebpf;
mod report;
mod tabular;
mod transform;
mod tui;
mod util;

use anyhow::Context;

use crate::{
    ebpf::{Metric, PerfBpf, PerfTarget, ProcessAggregation},
    report::RunConfig,
    tui::Tui,
};

mod cpu {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bpf/cpu.skel.rs"));
}

fn main() -> anyhow::Result<()> {
    let args: args::Args = argh::from_env();
    let config = RunConfig::try_from(args)?;
    let mut metric = PerfBpf::<ProcessAggregation>::new(
        &config.report.event(),
        &config.trigger,
        PerfTarget::SystemWide,
    )
    .with_context(|| {
            "Failed to open perf event. Are you root, or have set `kernel.perf_event_paranoid` properly?"
    })?;

    if config.interactive {
        return Tui::new(metric, config.duration, config.report).run();
    }

    let counts = metric.run(config.duration.as_secs() as u32)?;
    print!(
        "{}",
        config
            .report
            .format(&counts, metric.scale(), config.duration)
    );

    Ok(())
}
