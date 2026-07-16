use std::{fs::read_to_string, mem::MaybeUninit, time::Duration};

use crate::{cpu, util::parse_cpus};
use libbpf_rs::{
    Link, MapCore, MapFlags, MapHandle,
    skel::{OpenSkel, Skel, SkelBuilder},
};
use perf_event::hooks::sys;
use perf_event_open_sys as perf;

#[derive(Debug)]
pub enum Trigger {
    Count(u64),
    Freq(u32),
}

#[derive(Debug)]
pub enum Event {
    Clock,
    Majflt,
    Minflt,
}

impl Event {
    pub fn to_perf_type(&self) -> (u32, u64) {
        match self {
            Event::Clock => (
                sys::bindings::PERF_TYPE_SOFTWARE,
                sys::bindings::PERF_COUNT_SW_CPU_CLOCK as u64,
            ),
            Event::Majflt => (
                sys::bindings::PERF_TYPE_SOFTWARE,
                sys::bindings::PERF_COUNT_SW_PAGE_FAULTS_MAJ as u64,
            ),
            Event::Minflt => (
                sys::bindings::PERF_TYPE_SOFTWARE,
                sys::bindings::PERF_COUNT_SW_PAGE_FAULTS_MIN as u64,
            ),
        }
    }
}

#[allow(unused)]
#[derive(Debug)]
pub struct PerfBpf {
    events: Vec<(u32, i32)>,
    scale: u64,
    pidcnt: Option<MapHandle>,
    // links is not used directly, but dropping Link will disconnect event from ebpf prog.
    links: Vec<Link>,
}

impl PerfBpf {
    pub fn new(event: &Event, trigger: &Trigger) -> anyhow::Result<Self> {
        if matches!(event, Event::Majflt) && matches!(trigger, Trigger::Freq(_)) {
            anyhow::bail!("frequency sampling is not well supported for major page faults");
        }

        // Create perf trigger for each cpu: linux does not allow a event with all pid and all cpu at same time.
        let cpus = parse_cpus(&read_to_string("/sys/devices/system/cpu/online")?)?;
        let (perf_type, perf_config) = event.to_perf_type();
        let mut events = Vec::new();

        for i in cpus {
            let mut attrs = perf::bindings::perf_event_attr::default();

            attrs.size = std::mem::size_of::<perf::bindings::perf_event_attr>() as u32;
            attrs.type_ = perf_type;
            attrs.config = perf_config;
            match trigger {
                Trigger::Count(count) => {
                    attrs.set_freq(0);
                    attrs.sample_period = *count;
                }
                Trigger::Freq(freq) => {
                    attrs.set_freq(1);
                    attrs.sample_freq = *freq as u64;
                }
            }
            attrs.set_disabled(1);

            let ret = unsafe { perf::perf_event_open(&mut attrs, -1, i as i32, -1, 0) };

            if ret < 0 {
                anyhow::bail!(
                    "Failed to open perf event for cpu {}: {}",
                    i,
                    std::io::Error::last_os_error()
                );
            }
            events.push((i, ret));
        }

        let scale = match event {
            Event::Clock => 1,
            _ => match trigger {
                Trigger::Count(c) => *c,
                _ => 1,
            },
        };

        let skel_builder = cpu::CpuSkelBuilder::default();
        let mut open_object = MaybeUninit::uninit();
        let open_skel = skel_builder.open(&mut open_object)?;

        let mut skel = open_skel.load()?;
        skel.attach()?;

        let mut links = vec![];
        for (_, fd) in &events {
            links.push(skel.progs.fire.attach_perf_event(*fd)?);
        }

        let pidcnt = MapHandle::try_from(&skel.maps.pidcnt)?;

        Ok(Self {
            events,
            scale: scale,
            pidcnt: Some(pidcnt),
            links: links,
        })
    }
}

impl Metric for PerfBpf {
    fn launch(&mut self) -> anyhow::Result<()> {
        for (_, fd) in &self.events {
            let ret = unsafe { perf::ioctls::ENABLE(*fd, 0) };
            if ret < 0 {
                anyhow::bail!(
                    "Failed to enable perf event: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        // sleep for given time.
        //std::thread::sleep(Duration::from_secs(duration as u64));

        Ok(())
    }

    fn stop(&mut self) -> anyhow::Result<()> {
        for (_, fd) in &self.events {
            let ret = unsafe { perf::ioctls::DISABLE(*fd, 0) };
            if ret < 0 {
                anyhow::bail!(
                    "Failed to disable perf event: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        Ok(())
    }

    fn run(&mut self, duration: u32) -> anyhow::Result<Vec<(u32, u32)>> {
        self.launch()?;
        std::thread::sleep(Duration::from_secs(duration as u64));
        self.stop()?;
        self.read()
    }

    fn read(&mut self) -> anyhow::Result<Vec<(u32, u32)>> {
        let pidcnt = self
            .pidcnt
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("metric has not been initialized"))?;
        let mut counts = Vec::new();

        for key in pidcnt.keys() {
            let pid = u32::from_ne_bytes(
                key.as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid PID key in BPF map"))?,
            );
            if pid == 0 {
                continue;
            }

            let values = pidcnt
                .lookup_percpu(&key, MapFlags::ANY)?
                .ok_or_else(|| anyhow::anyhow!("BPF map key disappeared while reading"))?;
            let total = values.iter().try_fold(0_u32, |total, value| {
                let value = u32::from_ne_bytes(
                    value
                        .as_slice()
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid counter value in BPF map"))?,
                );
                total
                    .checked_add(value)
                    .ok_or_else(|| anyhow::anyhow!("Total counter overflow"))
            })?;

            counts.push((pid, total));
        }

        Ok(counts)
    }

    fn scale(&self) -> u64 {
        self.scale
    }
}

#[derive(Debug)]
pub struct TracepointBpf {}

pub trait Metric {
    fn run(&mut self, duration: u32) -> anyhow::Result<Vec<(u32, u32)>>;

    fn stop(&mut self) -> anyhow::Result<()>;

    fn launch(&mut self) -> anyhow::Result<()>;

    /// Read culumative counts, of (pid, count), without scaling
    fn read(&mut self) -> anyhow::Result<Vec<(u32, u32)>>;

    fn scale(&self) -> u64 {
        1
    }
}
