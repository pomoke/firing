mod args;
mod ebpf;
mod tabular;
mod util;

use std::{fs::read_to_string, mem::MaybeUninit, time::Duration};

use libbpf_rs::{
    MapCore, MapFlags,
    skel::{OpenSkel, Skel, SkelBuilder},
};
use perf_event::hooks::sys;
use perf_event_open_sys as perf;

use crate::{
    ebpf::{Metric, PerfBpf},
    tabular::Table,
    util::parse_cpus,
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

    let freq = args.freq.unwrap_or(9) as u32;
    let duration = args.duration.unwrap_or(15) as u32;
    let kth = args.topk.unwrap_or(10) as usize;

    let mut metric = PerfBpf::new(&ebpf::Event::Clock, &ebpf::Trigger::Freq(freq))?;
    let mut counts = metric.run(duration)?;

    counts.sort_by(|a, b| (b.1).cmp(&a.1));
    let mut table = Table::new([
        ("PID".to_owned(), 6),
        ("Count".to_owned(), 6),
        ("~%CPU".to_owned(), 6),
        ("Comm".to_owned(), 10),
    ]);

    for (pid, count) in counts.iter().take(kth) {
        let comm = proc_comm(*pid);
        table.push([
            pid.to_string(),
            count.to_string(),
            format!(
                "{:.1}",
                *count as f64 / (duration as f64 * freq as f64) * 100.
            ),
            comm.unwrap_or_else(|| "".to_owned()),
        ]);
    }

    print!(
        "{}",
        table.format(if args.numeral { Some(3) } else { None })
    );

    Ok(())
}
