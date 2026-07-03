use argh::FromArgs;

#[derive(FromArgs, Clone, Debug)]
/// A sample based top.
pub struct Args {
    /// do not try to resolve comm name
    #[argh(switch, short = 'n')]
    pub numeral: bool,
    /// count for majflt instead. subject to change.
    #[argh(switch, short = 'm')]
    pub page_fault: bool,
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
}
