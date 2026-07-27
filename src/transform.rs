use anyhow::anyhow;
use procfs::process::{MMapPath::Path, Process};

use crate::ebpf::ProcessIpKey;

pub trait KeyResolve {
    type Key;
    type Target;

    fn resolve(&self, key: &Self::Key) -> anyhow::Result<Self::Target>;
}

#[derive(Clone, Debug)]
pub struct DsoResolver;

impl KeyResolve for DsoResolver {
    type Key = ProcessIpKey;
    type Target = String;

    fn resolve(&self, key: &Self::Key) -> anyhow::Result<Self::Target> {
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
}
