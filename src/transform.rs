use std::marker::PhantomData;

use anyhow::anyhow;
use procfs::process::{MMapPath::Path, Process};

use crate::ebpf::ProcessIpKey;

pub trait KeyResolver {
    type Key;
    type Target;

    fn resolve(&self, key: Self::Key) -> anyhow::Result<Self::Target>;
    fn title(&self) -> &str {
        ""
    }
}

#[derive(Clone, Debug)]
pub struct IdentityResolver<T> {
    _phantom: PhantomData<T>,
}

impl<T> Default for IdentityResolver<T> {
    fn default() -> Self {
        Self {
            _phantom: PhantomData,
        }
    }
}

impl<T> KeyResolver for IdentityResolver<T> {
    type Key = T;
    type Target = T;

    fn resolve(&self, key: Self::Key) -> anyhow::Result<Self::Target> {
        Ok(key)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessCommResolver;

impl KeyResolver for ProcessCommResolver {
    type Key = u32;
    type Target = String;

    fn resolve(&self, pid: Self::Key) -> anyhow::Result<Self::Target> {
        let pid = i32::try_from(pid).map_err(|_| anyhow!("PID does not fit in i32: {pid}"))?;
        Ok(Process::new(pid)?.stat()?.comm)
    }
    fn title(&self) -> &str {
        "COMM"
    }
}

#[derive(Clone, Debug)]
pub struct DsoResolver;

impl KeyResolver for DsoResolver {
    type Key = ProcessIpKey;
    type Target = String;

    fn resolve(&self, key: Self::Key) -> anyhow::Result<Self::Target> {
        let pid = key.pid;
        let ip = key.ip;
        let proc = Process::new(pid as i32)?;
        let maps = proc.maps()?;
        let dso = maps
            .iter()
            .filter(|&map| map.address.0 >= ip && map.address.1 <= ip)
            .next()
            .map(|x| &x.pathname)
            .ok_or_else(|| anyhow!("failed to extract name"))?;

        match dso {
            Path(path) => path
                .to_str()
                .map(|x| x.to_owned())
                .ok_or_else(|| anyhow!("invalid name in utf8")),
            _ => {
                anyhow::bail!("not a path")
            }
        }
    }

    fn title(&self) -> &str {
        "DSO"
    }
}
