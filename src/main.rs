use std::{fs::read_to_string, mem::MaybeUninit, time::Duration};

use libbpf_rs::{
    MapCore, MapFlags,
    skel::{OpenSkel, Skel, SkelBuilder},
};
use perf_event::hooks::sys;
use perf_event_open_sys as perf;

use crate::tabular::Table;
mod args;
mod tabular;
mod cpu {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bpf/cpu.skel.rs"));
}

fn parse_cpus(spec: &str) -> anyhow::Result<Vec<u32>> {
    let mut cpus = Vec::new();
    let spec = spec.trim();
    for part in spec.split(",") {
        let parts: Vec<_> = part.split("-").collect();
        match parts.len() {
            1 => {
                let cpu: u32 = parts[0].parse()?;
                cpus.push(cpu);
            }
            2 => {
                let start: u32 = parts[0].parse()?;
                let end: u32 = parts[1].parse()?;
                cpus.extend(start..=end);
            }
            _ => {
                anyhow::bail!("Invalid CPU spec, this should not happen: {}", part);
            }
        }
    }
    Ok(cpus)
}

fn proc_comm(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/comm", pid);
    read_to_string(path).ok().map(|x| x.trim().to_owned())
}

fn main() {
    let args: args::Args = argh::from_env();

    // Create perf trigger for each cpu: linux does not allow a event with all pid and all cpu at same time.
    let cpus = parse_cpus(&read_to_string("/sys/devices/system/cpu/online").unwrap()).unwrap();
    let mut events = Vec::new();

    let freq = args.freq.unwrap_or(9) as u64;
    let duration = args.duration.unwrap_or(15) as u64;
    let kth = args.topk.unwrap_or(10) as usize;

    for i in cpus {
        let mut attrs = perf::bindings::perf_event_attr::default();

        attrs.size = std::mem::size_of::<perf::bindings::perf_event_attr>() as u32;
        attrs.type_ = sys::bindings::PERF_TYPE_SOFTWARE;
        attrs.config = sys::bindings::PERF_COUNT_SW_CPU_CLOCK as u64;
        attrs.set_freq(1);
        attrs.sample_freq = freq;
        attrs.set_disabled(1);

        let ret = unsafe { perf::perf_event_open(&mut attrs, -1, i as i32, -1, 0) };

        if ret < 0 {
            eprintln!(
                "Failed to open perf event for cpu {}: {}",
                i,
                std::io::Error::last_os_error()
            );
            return;
        }

        events.push((i, ret));
    }

    let skel_builder = cpu::CpuSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let open_skel = skel_builder.open(&mut open_object).unwrap();

    let mut skel = open_skel.load().unwrap();
    skel.attach().unwrap();

    let mut links = vec![];
    for (_, fd) in &events {
        links.push(skel.progs.fire.attach_perf_event(*fd).unwrap());
    }

    eprintln!("Sampling at {} Hz for {} s", freq, duration);
    for (_, fd) in &events {
        let ret = unsafe { perf::ioctls::ENABLE(*fd, 0) };
        if ret < 0 {
            eprintln!(
                "Failed to enable perf event: {}",
                std::io::Error::last_os_error()
            );
            return;
        }
    }
    // sleep for given time.
    std::thread::sleep(Duration::from_secs(duration));

    for (_, fd) in &events {
        let ret = unsafe { perf::ioctls::DISABLE(*fd, 0) };
        if ret < 0 {
            eprintln!(
                "Failed to disable perf event: {}",
                std::io::Error::last_os_error()
            );
            return;
        }
    }

    let mut counts: Vec<_> = skel
        .maps
        .pidcnt
        .keys()
        .map(|key| {
            let value = skel.maps.pidcnt.lookup_percpu(&key, MapFlags::ANY).unwrap();
            let pid = u32::from_ne_bytes(key.try_into().unwrap());
            let value = value.unwrap();
            let total: u32 = value
                .iter()
                .map(|x| u32::from_ne_bytes((x.clone()).try_into().unwrap()))
                .sum();
            (pid, total)
        })
        .filter(|(pid, _)| *pid != 0)
        .collect();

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

    for (_, event) in events {
        unsafe { libc::close(event) };
    }
}
