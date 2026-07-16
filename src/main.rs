mod args;
mod ebpf;
mod tabular;
mod tui;
mod util;

use std::{fs::read_to_string, mem::MaybeUninit, time::Duration};

use anyhow::Context;
use libbpf_rs::{
    MapCore, MapFlags,
    skel::{OpenSkel, Skel, SkelBuilder},
};
use perf_event::hooks::sys;
use perf_event_open_sys as perf;

use crate::{
    ebpf::{Metric, PerfBpf}, tabular::{Element, Table}, tui::Tui, util::parse_cpus,
};

mod cpu {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bpf/cpu.skel.rs"));
}

fn proc_comm(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/comm", pid);
    read_to_string(path).ok().map(|x| x.trim().to_owned())
}

fn main() -> anyhow::Result<()> {
    let args: args::Args = argh::from_env();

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
    let mut metric = PerfBpf::new(if args.majflt {&ebpf::Event::Majflt} else if args.minflt {&ebpf::Event::Minflt} else {&ebpf::Event::Clock}, trigger).with_context(|| {
        "Failed to open perf event. Are you root or have set `kernel.perf_event_paranoid` properly?"
    })?;
    if args.interactive {
        let mut tui = Tui::new(Box::new(metric), duration);
        tui.run(args)?;
        return Ok(())
    }
    let mut counts = metric.run(duration)?;
    let scale = metric.scale() as u32;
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

    print!(
        "{}",
        table.format(if args.numeral { Some(3) } else { None })
    );

    Ok(())
}
