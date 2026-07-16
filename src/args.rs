use argh::FromArgs;

#[derive(FromArgs, Clone, Debug)]
/// A sample based top.
pub struct Args {
    /// do not try to resolve comm name
    #[argh(switch, short = 'n')]
    pub numeral: bool,
    /// count for majflt
    #[argh(switch, short = 'M')]
    pub majflt: bool,
    /// count for minflt
    #[argh(switch, short = 'm')]
    pub minflt: bool,
    /// sample rate at Hz
    #[argh(option, short = 'f')]
    pub freq: Option<u32>,
    /// duration in seconds
    #[argh(option, short = 't')]
    pub duration: Option<u32>,
    /// sample period
    #[argh(option, short = 'p')]
    pub period: Option<u64>,
    /// show at most k processes
    #[argh(option, short = 'k')]
    pub topk: Option<u32>,
    /// run as loop
    #[argh(switch, short = 'i')]
    pub interactive: bool,
}
