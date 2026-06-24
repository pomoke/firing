use argh::FromArgs;

#[derive(FromArgs, Clone, Debug)]
/// A sample based top.
pub struct Args {
    /// do not try to resolve comm name.
    #[argh(switch, short = 'n')]
    pub numeral: bool,
    /// sample rate at Hz
    #[argh(option, short = 'c')]
    pub freq: Option<u32>,
    /// duration in seconds
    #[argh(option, short = 't')]
    pub duration: Option<u32>,
    /// show at most k processes
    #[argh(option, short = 'k')]
    pub topk: Option<u32>,
}
