pub fn parse_cpus(spec: &str) -> anyhow::Result<Vec<u32>> {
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
