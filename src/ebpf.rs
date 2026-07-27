use std::{
    fs::read_to_string,
    marker::PhantomData,
    mem::{MaybeUninit, size_of},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Duration,
};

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

/// Selects where perf events are scheduled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PerfTarget {
    /// Monitor every task by opening one event on each online CPU.
    #[default]
    SystemWide,
    /// Monitor one existing Linux task on any CPU.
    ///
    /// Linux interprets this value as a task ID. Monitoring every thread in a
    /// process requires resolving and targeting those task IDs separately.
    Task(u32),
}

impl PerfTarget {
    fn event_locations(self) -> anyhow::Result<Vec<(i32, i32)>> {
        match self {
            Self::SystemWide => {
                let cpus = parse_cpus(&read_to_string("/sys/devices/system/cpu/online")?)?;
                cpus.into_iter()
                    .map(|cpu| {
                        let cpu = i32::try_from(cpu)
                            .map_err(|_| anyhow::anyhow!("CPU ID does not fit in i32: {cpu}"))?;
                        Ok((-1, cpu))
                    })
                    .collect()
            }
            Self::Task(task) => {
                if task == 0 {
                    anyhow::bail!("task ID must be greater than zero");
                }
                let task = i32::try_from(task)
                    .map_err(|_| anyhow::anyhow!("task ID does not fit in i32: {task}"))?;
                Ok(vec![(task, -1)])
            }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProcessIpKey {
    pub ip: u64,
    pub pid: u32,
}

#[derive(Debug)]
pub struct ProcessAggregation;

#[derive(Debug)]
pub struct ProcessIpAggregation;

#[derive(Debug)]
pub struct DsoAggregation;

/// Defines how samples are grouped in BPF and decoded in userspace.
pub trait Aggregation {
    type Key;

    fn configure(open_skel: &mut cpu::OpenCpuSkel<'_>) -> anyhow::Result<()>;
    fn attach(skel: &mut cpu::CpuSkel<'_>, fd: i32) -> anyhow::Result<Link>;
    fn counts_map(skel: &cpu::CpuSkel<'_>) -> anyhow::Result<MapHandle>;
    /// Decode a map key, returning `None` for entries that should be ignored.
    fn decode_key(bytes: &[u8]) -> anyhow::Result<Option<Self::Key>>;
}

impl Aggregation for ProcessAggregation {
    type Key = u32;

    fn configure(open_skel: &mut cpu::OpenCpuSkel<'_>) -> anyhow::Result<()> {
        open_skel.maps.pidcnt.set_autocreate(true)?;
        open_skel.progs.count_process.set_autoload(true);
        Ok(())
    }

    fn attach(skel: &mut cpu::CpuSkel<'_>, fd: i32) -> anyhow::Result<Link> {
        Ok(skel.progs.count_process.attach_perf_event(fd)?)
    }

    fn counts_map(skel: &cpu::CpuSkel<'_>) -> anyhow::Result<MapHandle> {
        Ok(MapHandle::try_from(&skel.maps.pidcnt)?)
    }

    fn decode_key(bytes: &[u8]) -> anyhow::Result<Option<Self::Key>> {
        let pid = u32::from_ne_bytes(
            bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid PID key in BPF map"))?,
        );
        Ok((pid != 0).then_some(pid))
    }
}

impl Aggregation for ProcessIpAggregation {
    type Key = ProcessIpKey;

    fn configure(open_skel: &mut cpu::OpenCpuSkel<'_>) -> anyhow::Result<()> {
        open_skel.maps.dsocnt.set_autocreate(true)?;
        open_skel.progs.count_proc_ip.set_autoload(true);
        Ok(())
    }

    fn attach(skel: &mut cpu::CpuSkel<'_>, fd: i32) -> anyhow::Result<Link> {
        Ok(skel.progs.count_proc_ip.attach_perf_event(fd)?)
    }

    fn counts_map(skel: &cpu::CpuSkel<'_>) -> anyhow::Result<MapHandle> {
        Ok(MapHandle::try_from(&skel.maps.dsocnt)?)
    }

    fn decode_key(bytes: &[u8]) -> anyhow::Result<Option<Self::Key>> {
        if bytes.len() != size_of::<ProcessIpKey>() {
            anyhow::bail!("invalid process/%IP key in BPF map");
        }

        let ip = u64::from_ne_bytes(
            bytes[..size_of::<u64>()]
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid %IP in BPF map key"))?,
        );
        let pid_offset = size_of::<u64>();
        let pid = u32::from_ne_bytes(
            bytes[pid_offset..pid_offset + size_of::<u32>()]
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid PID in BPF map key"))?,
        );

        Ok((pid != 0).then_some(ProcessIpKey { ip, pid }))
    }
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
pub struct PerfBpf<A> {
    events: Vec<OwnedFd>,
    scale: u64,
    counts: MapHandle,
    // links is not used directly, but dropping Link will disconnect event from ebpf prog.
    links: Vec<Link>,
    aggregation: PhantomData<A>,
}

impl<A: Aggregation> PerfBpf<A> {
    pub fn new(event: &Event, trigger: &Trigger, target: PerfTarget) -> anyhow::Result<Self> {
        if matches!(event, Event::Majflt) && matches!(trigger, Trigger::Freq(_)) {
            anyhow::bail!("frequency sampling is not well supported for major page faults");
        }

        let (perf_type, perf_config) = event.to_perf_type();
        let mut events = Vec::new();

        for (pid, cpu) in target.event_locations()? {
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

            let ret = unsafe { perf::perf_event_open(&mut attrs, pid, cpu, -1, 0) };

            if ret < 0 {
                anyhow::bail!(
                    "Failed to open perf event for pid {pid}, cpu {cpu}: {}",
                    std::io::Error::last_os_error()
                );
            }
            // SAFETY: perf_event_open returned a new, owned file descriptor.
            events.push(unsafe { OwnedFd::from_raw_fd(ret) });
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
        let mut open_skel = skel_builder.open(&mut open_object)?;
        open_skel.maps.pidcnt.set_autocreate(false)?;
        open_skel.maps.dsocnt.set_autocreate(false)?;
        open_skel.progs.count_process.set_autoload(false);
        open_skel.progs.count_proc_ip.set_autoload(false);
        A::configure(&mut open_skel)?;

        let mut skel = open_skel.load()?;
        skel.attach()?;

        let mut links = vec![];
        for event in &events {
            links.push(A::attach(&mut skel, event.as_raw_fd())?);
        }

        let counts = A::counts_map(&skel)?;

        Ok(Self {
            events,
            scale,
            counts,
            links,
            aggregation: PhantomData,
        })
    }
}

impl<A: Aggregation> Metric for PerfBpf<A> {
    type Key = A::Key;

    fn launch(&mut self) -> anyhow::Result<()> {
        for event in &self.events {
            let ret = unsafe { perf::ioctls::ENABLE(event.as_raw_fd(), 0) };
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
        for event in &self.events {
            let ret = unsafe { perf::ioctls::DISABLE(event.as_raw_fd(), 0) };
            if ret < 0 {
                anyhow::bail!(
                    "Failed to disable perf event: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        Ok(())
    }

    fn read(&mut self) -> anyhow::Result<Vec<(Self::Key, u32)>> {
        let mut counts = Vec::new();

        for raw_key in self.counts.keys() {
            let Some(key) = A::decode_key(&raw_key)? else {
                continue;
            };

            let values = self
                .counts
                .lookup_percpu(&raw_key, MapFlags::ANY)?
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

            counts.push((key, total));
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
    type Key;

    fn stop(&mut self) -> anyhow::Result<()>;
    fn launch(&mut self) -> anyhow::Result<()>;
    /// Read cumulative, unscaled counts.
    fn read(&mut self) -> anyhow::Result<Vec<(Self::Key, u32)>>;
    fn run(&mut self, duration: u32) -> anyhow::Result<Vec<(Self::Key, u32)>> {
        self.launch()?;
        std::thread::sleep(Duration::from_secs(duration as u64));
        self.stop()?;
        self.read()
    }

    fn scale(&self) -> u64 {
        1
    }
}
